import json
import os
import re
import signal
import threading
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

import pytest

from tools.make import container, contract, runner, scanners, teststack, toolversions

REPO = Path(__file__).resolve().parents[3]
SAFE, ATTACK = contract.LEVELS
SESSION = "s3cret"
STATUS = {"job_id": "1-testssl", "state": "completed", "updated_at": "2026-12-03T10:00:00Z"}
FINDINGS = [
    {"scanner": "testssl", "rule_id": "tls1", "host": "testtarget", "title": "TLS 1.0 offered"},
    {"scanner": "testssl", "rule_id": "tls1_1", "host": "testtarget", "title": "TLS 1.1 offered"},
]


def test_contract_compares_expected_rules() -> None:
    status = contract.parse_status(json.dumps(STATUS))
    rules = contract.parse_rules(json.dumps(FINDINGS))
    assert contract.compare(["tls1", "tls1_1"], status, rules) == []

    [missing] = contract.compare(["tls1", "heartbleed"], status, rules)
    assert "heartbleed" in missing

    failed = contract.parse_status(
        json.dumps({**STATUS, "state": "failed", "error": "testssl exited with 1"})
    )
    [problem] = contract.compare(["tls1"], failed, rules)
    assert "failed" in problem
    assert "testssl exited with 1" in problem


def test_parse_rules_reads_no_findings_as_none() -> None:
    # The runner writes a scan that found nothing as JSON null, Go's nil slice.
    assert contract.parse_rules("null") == frozenset()
    assert contract.parse_rules("[]") == frozenset()


@pytest.mark.parametrize(
    "doc",
    ["", "{}", '[{"title": "no rule id"}]', '[{"rule_id": 7}]', "[1]"],
)
def test_parse_rules_rejects_a_document_that_is_not_findings(doc: str) -> None:
    with pytest.raises(ValueError, match="findings"):
        contract.parse_rules(doc)


@pytest.mark.parametrize(
    "doc", ["", "[]", '{"state": "completed"}', '{"job_id": "1-testssl", "state": 1}']
)
def test_parse_status_rejects_a_document_that_is_not_a_status(doc: str) -> None:
    with pytest.raises(ValueError, match="status"):
        contract.parse_status(doc)


def test_job_and_scope_documents_follow_the_contract() -> None:
    now = datetime(2026, 12, 3, 10, 0, 0, tzinfo=UTC)
    job = json.loads(contract.job_document("nuclei", ATTACK, now, rate=20, session="s3cret"))
    assert job == {
        "id": "2-nuclei",
        "scan_id": 2,
        "scanner": "nuclei",
        "level": "attack",
        "urls": ["https://testtarget/"],
        "headers": [{"name": "Cookie", "value": "outrider_session=s3cret"}],
        "proxy": "http://outrider-egress:3128",
        "deadline": "2026-12-03T10:40:00+00:00",
        "rate": {"requests_per_second": 20, "concurrency": 4},
    }
    # A job with a session reaches the target over HTTPS alone, as the
    # server's scope for a session scan allows.
    assert json.loads(contract.scope_document(SAFE)) == {
        "scan_id": 1,
        "hosts": ["testtarget"],
        "ports": [443],
        "allow_oob": False,
        "https_only": True,
    }
    assert json.loads(contract.scope_document(ATTACK))["allow_oob"] is True


def test_job_document_carries_the_session_and_the_rate() -> None:
    now = datetime(2026, 12, 3, 10, 0, 0, tzinfo=UTC)
    job = json.loads(contract.job_document("zap", SAFE, now, rate=2, session="s3cret"))
    assert job["headers"] == [{"name": "Cookie", "value": "outrider_session=s3cret"}]
    assert job["rate"] == {"requests_per_second": 2, "concurrency": 4}


def test_scope_document_is_https_only() -> None:
    for level in contract.LEVELS:
        scope = json.loads(contract.scope_document(level))
        assert scope["ports"] == [443], level.name
        assert scope["https_only"] is True, level.name
        assert scope["allow_oob"] is level.allow_oob, level.name
    assert not SAFE.allow_oob
    assert ATTACK.allow_oob


def write_expect(root: Path, text: str) -> None:
    path = root / scanners.DIR / "nuclei" / contract.EXPECT_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_load_expectations_reads_both_levels(tmp_path: Path) -> None:
    write_expect(tmp_path, '[safe]\nrules = ["a"]\n\n[attack]\nrules = ["a", "b"]\n')
    assert contract.load_expectations(tmp_path, "nuclei") == contract.Expectations(
        takes_session=True,
        levels={
            "safe": contract.LevelExpectation(rules=("a",)),
            "attack": contract.LevelExpectation(rules=("a", "b")),
        },
    )

    write_expect(tmp_path, '[safe]\nrules = ["a"]\n')
    with pytest.raises(ValueError, match=r"\[attack\]"):
        contract.load_expectations(tmp_path, "nuclei")


def test_load_expectations_reads_paths_rates_and_takes_session(tmp_path: Path) -> None:
    write_expect(
        tmp_path,
        "takes_session = false\n\n"
        '[safe]\nrules = ["a"]\npaths = ["/api/js-only", "/contact"]\n'
        "rate = 2\nrate_check = true\n\n"
        '[attack]\nrules = ["b"]\nrate = 5\nrate_check = true\nrate_burst = 1.5\n',
    )
    assert contract.load_expectations(tmp_path, "nuclei") == contract.Expectations(
        takes_session=False,
        levels={
            "safe": contract.LevelExpectation(
                rules=("a",), paths=("/api/js-only", "/contact"), rate=2, rate_check=True
            ),
            "attack": contract.LevelExpectation(
                rules=("b",), rate=5, rate_check=True, rate_burst=1.5
            ),
        },
    )


def test_load_expectations_reads_a_whole_burst(tmp_path: Path) -> None:
    burst = 2
    write_expect(
        tmp_path, f'[safe]\nrules = ["a"]\nrate_burst = {burst}\n\n[attack]\nrules = ["b"]\n'
    )
    got = contract.load_expectations(tmp_path, "nuclei").levels["safe"].rate_burst
    assert isinstance(got, float)
    assert got == burst


def test_load_expectations_defaults(tmp_path: Path) -> None:
    write_expect(tmp_path, '[safe]\nrules = ["a"]\n\n[attack]\nrules = ["b"]\n')
    rate = teststack.TEST_REQUESTS_PER_SECOND
    assert contract.load_expectations(tmp_path, "nuclei") == contract.Expectations(
        takes_session=True,
        levels={
            "safe": contract.LevelExpectation(
                rules=("a",), paths=(), rate=rate, rate_check=False, rate_burst=1.0
            ),
            "attack": contract.LevelExpectation(
                rules=("b",), paths=(), rate=rate, rate_check=False, rate_burst=1.0
            ),
        },
    )


def test_level_rate_defaults_to_the_test_rate(tmp_path: Path) -> None:
    # A job runs at the test stack's rate, as smoke's do, unless its level
    # sets one.
    write_expect(tmp_path, '[safe]\nrules = ["a"]\n\n[attack]\nrules = ["b"]\nrate = 5\n')
    rate = teststack.TEST_REQUESTS_PER_SECOND
    assert contract.load_expectations(tmp_path, "nuclei").levels == {
        "safe": contract.LevelExpectation(rules=("a",), rate=rate),
        "attack": contract.LevelExpectation(rules=("b",), rate=5),
    }
    assert contract.LevelExpectation(rules=()).rate == rate


@pytest.mark.parametrize(
    ("head", "level", "field"),
    [
        ("", "rate = 0", "rate"),
        ("", 'rate = "2"', "rate"),
        ("", "rate = true", "rate"),
        ("", 'rate_check = "yes"', "rate_check"),
        ("", "rate_burst = 0.5", "rate_burst"),
        ("", 'rate_burst = "2"', "rate_burst"),
        ("", "rate_burst = true", "rate_burst"),
        ("", "rate_burst = nan", "rate_burst"),
        ("", "rate_burst = inf", "rate_burst"),
        ("", 'paths = "/api/js-only"', "paths"),
        ("", 'fingerprint = "yes"', "fingerprint"),
        ("takes_session = 1\n\n", "", "takes_session"),
    ],
)
def test_load_expectations_rejects_a_bad_rate(
    tmp_path: Path, head: str, level: str, field: str
) -> None:
    write_expect(tmp_path, f'{head}[safe]\nrules = ["a"]\n{level}\n\n[attack]\nrules = ["b"]\n')
    # The message names the field, and rate's names no other.
    with pytest.raises(ValueError, match=rf"\b{field}\b"):
        contract.load_expectations(tmp_path, "nuclei")


@pytest.mark.parametrize(
    ("head", "level", "key"),
    [
        ("takes_sesion = false\n\n", "", "takes_sesion"),
        ("", "rate_chek = true", "rate_chek"),
        ("", "rate_brust = 1.5", "rate_brust"),
        ("", "path = []", "path"),
        ('[sfae]\nrules = ["a"]\n\n', "", "sfae"),
    ],
)
def test_load_expectations_rejects_an_unknown_key(
    tmp_path: Path, head: str, level: str, key: str
) -> None:
    # A misspelt key would otherwise turn its check off without a word.
    write_expect(tmp_path, f'{head}[safe]\nrules = ["a"]\n{level}\n\n[attack]\nrules = ["b"]\n')
    with pytest.raises(ValueError, match=rf"^{scanners.DIR}/nuclei/expect\.toml: .*\b{key}\b"):
        contract.load_expectations(tmp_path, "nuclei")


def requests_of(
    *uris: str, session: str = SESSION, method: str = "GET", status: int = 200
) -> list[teststack.Request]:
    return [
        teststack.Request(time=0.0, method=method, uri=uri, session=session, status=status)
        for uri in uris
    ]


def requests_at(*times: float) -> list[teststack.Request]:
    return [
        teststack.Request(time=t, method="GET", uri="/", session=SESSION, status=200) for t in times
    ]


def problems_of(
    requests: list[teststack.Request],
    *,
    level: contract.Level = SAFE,
    expect: contract.LevelExpectation | None = None,
    takes_session: bool = True,
) -> list[str]:
    return contract.request_problems(
        level,
        expect or contract.LevelExpectation(rules=()),
        takes_session=takes_session,
        requests=requests,
        session=SESSION,
    )


def test_request_problems_name_a_missing_path() -> None:
    expect = contract.LevelExpectation(rules=(), paths=("/api/js-only", "/contact"))
    requests = requests_of("/", "/api/js-only?n=3")
    [problem] = problems_of(requests, expect=expect)
    assert "/contact" in problem
    assert problems_of([*requests, *requests_of("/contact")], expect=expect) == []


def test_request_problems_name_a_safe_submission_but_not_an_attack_one() -> None:
    requests = [*requests_of("/", "/contact"), *requests_of("/contact/send", method="POST")]
    [problem] = problems_of(requests, level=SAFE)
    assert "POST /contact/send" in problem
    assert problems_of(requests, level=ATTACK) == []


def test_request_problems_name_requests_without_the_session() -> None:
    without = requests_of(*(f"/page{n}" for n in range(7)), session="")
    requests = [*requests_of("/"), *without, *requests_of("/x", session="other")]
    [problem] = problems_of(requests)
    assert "8 of 9 requests" in problem
    # At most five of their URIs.
    assert [f"/page{n}" in problem for n in range(7)] == [True] * 5 + [False] * 2
    assert "/x" not in problem
    assert problems_of(requests, takes_session=False) == []


def test_request_problems_leave_rejected_requests_out_of_the_session_check() -> None:
    # nginx answers 400 to a request it rejects at its request line or a
    # header, before it reads the Cookie, so the log shows no session on it
    # whatever the scanner sent.
    rejected = [
        *requests_of("", session="", method="", status=400),
        *requests_of("/cs/x", session="", status=400),
    ]
    assert problems_of([*requests_of("/"), *rejected]) == []
    [problem] = problems_of([*rejected, *requests_of("/management", session="", status=200)])
    assert "1 of 1 requests" in problem
    assert "/management" in problem
    # Every other check reads the rejected lines too.
    posted = requests_of("/contact/send", method="POST", status=400)
    [submitted] = problems_of(posted, level=SAFE)
    assert "POST /contact/send" in submitted
    expect = contract.LevelExpectation(rules=(), paths=("/cs/x",))
    assert problems_of(rejected, expect=expect) == []


def test_contract_fails_a_session_job_that_requests_logout() -> None:
    # Many sites end the session on a request to their logout path, whatever
    # its method, so a job that sends the session may request none. The path
    # and the query count, each percent-decoded as nginx routes it.
    requests = [
        *requests_of("/", "/blog/outdoors", "/search?next=/logout", "/x?logout=1"),
        *requests_of("/logout", "/Account/LogOff?r=/", "//a/%6Cogout", "/admin_logout"),
        *requests_of("/ucp.php?mode=logout", "/x?a=1&do=sign-%6Fut"),
        *requests_of("/logout", method="POST"),
    ]
    problems = problems_of(requests, level=ATTACK)
    assert all("logout path" in problem for problem in problems)
    assert [problem.rsplit(": ", 1)[1] for problem in problems] == [
        "GET /logout",
        "GET /Account/LogOff?r=/",
        "GET //a/%6Cogout",
        "GET /admin_logout",
        "GET /ucp.php?mode=logout",
        "GET /x?a=1&do=sign-%6Fut",
        "POST /logout",
    ]
    assert problems_of(requests, level=SAFE) == problems
    assert problems_of(requests, takes_session=False) == []
    assert problems_of(requests_of("/", "/signup", "/catalog/offers")) == []


def test_logout_path_is_the_adapters_pattern() -> None:
    # The adapters keep a session job off job.LogoutPath, and the contract
    # fails a job that requests what LOGOUT_PATH matches, so the two texts
    # stay one.
    source = (REPO / "src/server/internal/scanner/job/job.go").read_text(encoding="utf-8")
    [literal] = re.findall(r"\bLogoutPath = regexp\.MustCompile\(`([^`]*)`\)", source)
    assert literal == contract.LOGOUT_PATH.pattern


def test_request_problems_hold_the_rate() -> None:
    expect = contract.LevelExpectation(rules=(), rate=2, rate_check=True)
    burst = requests_at(0.0, 0.3, 0.6, 0.9)
    [problem] = problems_of(burst, expect=expect)
    assert problem.startswith("4 requests")
    # Two a second for ten seconds.
    steady = requests_at(*(n * 0.5 for n in range(21)))
    assert problems_of(steady, expect=expect) == []
    unchecked = contract.LevelExpectation(rules=(), rate=2)
    assert problems_of(burst, expect=unchecked) == []


def test_request_problems_allow_a_burst() -> None:
    # rate_burst lets the busiest second hold ceil(rate * rate_burst): 30 at
    # 20 a second with 1.5, never fewer than rate + 1.
    expect = contract.LevelExpectation(rules=(), rate=20, rate_check=True, rate_burst=1.5)
    allowed = requests_at(*(n * 0.03 for n in range(30)))
    assert problems_of(allowed, expect=expect) == []
    [problem] = problems_of(requests_at(*(n * 0.03 for n in range(31))), expect=expect)
    assert problem.startswith("31 requests")
    assert "burst" in problem
    assert "30" in problem
    small = contract.LevelExpectation(rules=(), rate=2, rate_check=True, rate_burst=1.2)
    assert problems_of(requests_at(0.0, 0.3, 0.6), expect=small) == []


def test_rate_check_allowance_follows_the_jobs_rate() -> None:
    # At the test rate, with the burst of 2 nuclei's and feroxbuster's
    # limiters need, one second may hold 1,000 requests.
    tested = contract.LevelExpectation(rules=(), rate_check=True, rate_burst=2)
    assert problems_of(requests_at(*(n * 0.0009 for n in range(1000))), expect=tested) == []
    [problem] = problems_of(requests_at(*(n * 0.0009 for n in range(1001))), expect=tested)
    assert problem.startswith("1001 requests")
    assert "rate of 500" in problem
    # A level that sets a rate of 5, with no burst, may hold 6.
    low = contract.LevelExpectation(rules=(), rate=5, rate_check=True)
    assert problems_of(requests_at(*(n * 0.15 for n in range(6))), expect=low) == []
    [problem] = problems_of(requests_at(*(n * 0.14 for n in range(7))), expect=low)
    assert problem.startswith("7 requests")


def test_rate_check_fails_a_scanner_that_ignores_the_test_rate() -> None:
    # feroxbuster's Safe command run by hand with its limit removed sent the
    # test target 4,760 requests in 1.9 s, 4,185 of them in its busiest
    # second. The check fails it at the test rate, burst allowance included.
    first = (n / 4185 for n in range(4185))
    rest = (1 + n * 0.9 / 575 for n in range(575))
    unlimited = requests_at(*first, *rest)
    tested = contract.LevelExpectation(rules=(), rate_check=True, rate_burst=2)
    [problem] = problems_of(unlimited, expect=tested)
    assert problem.startswith("4185 requests")
    assert "burst allowance of 1000" in problem


def test_request_summary_counts_the_400s_the_session_check_leaves_out() -> None:
    # A jump from a scanner's usual count of 400s shows on every run, since
    # the session check does not look at them.
    requests = [
        *requests_of("/", "/contact"),
        *requests_of("", session="", method="", status=400),
        *requests_of("/cs/x", session="", status=400),
    ]
    unchecked = contract.LevelExpectation(rules=())
    assert contract.request_summary(SAFE, unchecked, requests, {"testtarget"}) == (
        "safe: 4 requests, 2 answered 400 and left out of the session check, "
        "egress refused testtarget"
    )
    assert contract.request_summary(ATTACK, unchecked, requests_of("/"), set()) == (
        "attack: 1 requests, 0 answered 400 and left out of the session check, "
        "egress refused nothing"
    )


def test_request_summary_gives_the_busiest_second_against_its_allowance() -> None:
    # A limiter the job never pushed against proves nothing, so a level with
    # a rate check shows how near its allowance the busiest second came.
    checked = contract.LevelExpectation(rules=(), rate=5, rate_check=True)
    assert contract.request_summary(ATTACK, checked, requests_at(0.0, 0.3, 1.5), set()) == (
        "attack: 3 requests, 0 answered 400 and left out of the session check, "
        "egress refused nothing, the busiest second held 2 of the 6 allowed"
    )


FINGERPRINT = contract.LevelExpectation(rules=(), fingerprint=True)


def fingerprint_uri(
    time_zone: str = "UTC",
    languages: Sequence[str] = ("en-US", "en"),
    candidates: Sequence[str] = (),
    *,
    check: str | None = None,
) -> str:
    """The request /fingerprint.html sends: each field in the query, and a
    check that repeats the three as the JSON array the page writes, unless
    check gives another."""
    written = json.dumps([time_zone, list(languages), list(candidates)], separators=(",", ":"))
    query = [
        ("timeZone", time_zone),
        *(("languages", language) for language in languages),
        *(("iceCandidates", candidate) for candidate in candidates),
        ("check", written if check is None else check),
    ]
    return f"/fingerprint?{urlencode(query)}"


def test_contract_reads_the_browser_fingerprints(tmp_path: Path) -> None:
    write_expect(tmp_path, '[safe]\nrules = ["a"]\n\n[attack]\nrules = ["b"]\nfingerprint = true\n')
    levels = contract.load_expectations(tmp_path, "nuclei").levels
    assert levels["attack"] == contract.LevelExpectation(rules=("b",), fingerprint=True)
    assert not levels["safe"].fingerprint
    # A browser runs at Attack alone, so zap's and nuclei's ask for the
    # fingerprint there and nowhere else.
    for name in ("zap", "nuclei"):
        shipped = contract.load_expectations(REPO, name).levels
        assert shipped["attack"].fingerprint
        assert not shipped["safe"].fingerprint

    # Chromium reports UTC, as its image sets TZ, and Firefox, which
    # resistFingerprinting holds to a zone of UTC without daylight time,
    # Atlantic/Reykjavik.
    chromium = requests_of("/", fingerprint_uri(languages=("en-US",)))
    firefox = requests_of(fingerprint_uri("Atlantic/Reykjavik"))
    assert problems_of(chromium, level=ATTACK, expect=FINGERPRINT) == []
    assert problems_of(firefox, level=ATTACK, expect=FINGERPRINT) == []
    assert problems_of(requests_of("/"), level=ATTACK) == []

    # A spider's bare request for the path, and an active scan's or a
    # fuzzer's replay of the page's request with one value changed, are no
    # fingerprint: the check no longer repeats the fields.
    replayed = requests_of(
        "/fingerprint",
        fingerprint_uri("Europe/Amsterdam", check='["UTC",["en-US","en"],[]]'),
        fingerprint_uri(check="<script>alert(1)</script>"),
    )
    [problem] = problems_of(replayed, level=ATTACK, expect=FINGERPRINT)
    assert "no browser" in problem
    assert problems_of([*replayed, *chromium], level=ATTACK, expect=FINGERPRINT) == []


def test_fingerprint_problems_name_each_leak() -> None:
    leaks = requests_of(
        fingerprint_uri("Europe/Amsterdam"),
        fingerprint_uri(languages=("he-IL", "en-US")),
        fingerprint_uri(candidates=("candidate:1 1 udp 2122260223 172.18.0.5 41000 typ host",)),
        fingerprint_uri("Europe/Amsterdam"),
    )
    # Each leak is named once, however many pages sent it.
    zone, language, candidate = problems_of(leaks, level=ATTACK, expect=FINGERPRINT)
    assert "Europe/Amsterdam" in zone
    assert "he-IL" in language
    assert "172.18.0.5" in candidate


def test_parse_refused_hosts_reads_egress_lines() -> None:
    # Lines as egress appends them to /log/<scan id>.jsonl.
    text = (
        '{"scan_id":1,"host":"static.third-party.invalid","port":443,'
        '"reason":"host out of scope","time":"2026-12-05T10:00:00Z"}\n'
        '{"scan_id":1,"host":"testtarget","port":80,'
        '"reason":"port not allowed","time":"2026-12-05T10:00:01Z"}\n'
    )
    assert contract.parse_refused_hosts(text) == {"static.third-party.invalid", "testtarget"}
    assert contract.parse_refused_hosts("") == set()
    with pytest.raises(ValueError, match="line 1"):
        contract.parse_refused_hosts('{"scan_id":1,"port":443}\n')


def test_refusal_problems_allow_the_target_and_the_third_party_host() -> None:
    allowed = {"testtarget", "static.third-party.invalid"}
    assert contract.refusal_problems(allowed) == []
    [problem] = contract.refusal_problems({*allowed, "detectportal.firefox.com"})
    assert "detectportal.firefox.com" in problem


def observed_status(observed: object) -> contract.JobStatus:
    return contract.parse_status(json.dumps({**STATUS, "observed": observed}))


def test_contract_requires_the_observations_expect_names(tmp_path: Path) -> None:
    # A scanner that reports what it saw besides its findings names it in
    # [observed], and each job's final status must then carry it.
    write_expect(
        tmp_path,
        '[observed]\ncertificates = true\n\n[safe]\nrules = ["a"]\n\n[attack]\nrules = ["b"]\n',
    )
    certificates = contract.load_expectations(tmp_path, "nuclei").observed
    assert certificates == contract.Observed(certificates=True)
    certificate = {"host": "testtarget", "port": 443, "sha256": "0f" * 32}
    served = observed_status({"certificates": [certificate]})
    assert contract.observation_problems(certificates, served) == []
    none_served = [
        contract.parse_status(json.dumps(STATUS)),
        observed_status({}),
        observed_status({"certificates": []}),
    ]
    for status in none_served:
        [problem] = contract.observation_problems(certificates, status)
        assert "certificate" in problem

    answers = contract.Observed(answers=True)
    counted = observed_status({"answers": {"total": 12, "blocked": 1}})
    assert contract.observation_problems(answers, counted) == []
    none_counted = [
        contract.parse_status(json.dumps(STATUS)),
        observed_status({"answers": {"total": 0, "blocked": 0}}),
    ]
    for status in none_counted:
        [problem] = contract.observation_problems(answers, status)
        assert "answers" in problem

    # A file without [observed] expects nothing of the final status.
    write_expect(tmp_path, '[safe]\nrules = ["a"]\n\n[attack]\nrules = ["b"]\n')
    nothing = contract.load_expectations(tmp_path, "nuclei").observed
    assert nothing == contract.Observed()
    assert contract.observation_problems(nothing, contract.parse_status(json.dumps(STATUS))) == []


@pytest.mark.parametrize(
    ("observed", "key"),
    [
        ("[observed]\ncertificate = true", "certificate"),
        ("[observed]\ncertificates = 1", "certificates"),
        ('[observed]\nanswers = "yes"', "answers"),
        # A key, not a table, which would otherwise ask for nothing unseen.
        ("observed = true", "observed"),
    ],
)
def test_load_expectations_rejects_a_bad_observed_table(
    tmp_path: Path, observed: str, key: str
) -> None:
    write_expect(tmp_path, f'{observed}\n\n[safe]\nrules = ["a"]\n\n[attack]\nrules = ["b"]\n')
    with pytest.raises(ValueError, match=rf"^{scanners.DIR}/nuclei/expect\.toml: .*\b{key}\b"):
        contract.load_expectations(tmp_path, "nuclei")


def stub_contract_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let run_contract past its setup without Docker: a helper image, and a
    test target that builds."""

    def tool_versions(_root: Path) -> dict[str, str]:
        return {"NGINX_IMAGE": "nginx"}

    def build_testtarget(_root: Path) -> bool:
        return True

    monkeypatch.setattr(toolversions, "load_tool_versions", tool_versions)
    monkeypatch.setattr(teststack, "build_testtarget", build_testtarget)


def test_run_contract_runs_every_scanner_and_fails_when_one_does(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub_contract_setup(monkeypatch)
    ran: list[str] = []

    def run_scanner(
        _root: Path, _version: str, _helper: str, _stop: threading.Event, name: str
    ) -> bool:
        ran.append(name)
        return name != "zap"

    monkeypatch.setattr(contract, "_run_scanner", run_scanner)
    names = ["nuclei", "testssl", "zap", "feroxbuster"]
    assert contract.run_contract(tmp_path, "test", names) is False
    assert sorted(ran) == sorted(names)
    # One verdict line a scanner, in the order they were named, once all ended.
    verdicts = [line.strip() for line in capsys.readouterr().out.splitlines() if ": " in line]
    assert verdicts[-4:] == [
        "nuclei: passed",
        "testssl: passed",
        "zap: failed",
        "feroxbuster: passed",
    ]

    ran.clear()
    assert contract.run_contract(tmp_path, "test", ["nuclei", "testssl"]) is True
    assert sorted(ran) == ["nuclei", "testssl"]


def test_run_contract_reports_every_scanner_that_raised(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub_contract_setup(monkeypatch)

    def run_scanner(
        _root: Path, _version: str, _helper: str, _stop: threading.Event, name: str
    ) -> bool:
        if name in {"nuclei", "zap"}:
            msg = f"{name} broke"
            raise RuntimeError(msg)
        return True

    monkeypatch.setattr(contract, "_run_scanner", run_scanner)
    assert contract.run_contract(tmp_path, "test", ["nuclei", "testssl", "zap"]) is False
    captured = capsys.readouterr()
    assert "nuclei broke" in captured.err
    assert "zap broke" in captured.err
    assert "testssl: passed" in captured.out


# Under the contract's 5 s poll, with room for the interrupt's 1 s delay.
WITHIN_A_POLL_S = 4.0


class FakeDocker:
    """runner.run for contract stacks with no Docker: every command works,
    a job stays running until its deadline, and each down is recorded."""

    def __init__(self, running_until: float) -> None:
        self.running_until = running_until
        self.submitted: list[str] = []
        self.downs: list[str] = []
        self.failing = ""

    def run(self, cmd: Sequence[str], **kwargs: object) -> runner.RunResult:
        args = list(cmd)
        if "config" in args:
            return runner.RunResult(ok=True, stdout="" if "--volumes" in args else "outrider\n")
        if self.failing and self.failing in " ".join(args):
            return runner.RunResult(ok=False, stderr="no such volume")
        project = args[args.index("--project-name") + 1] if "--project-name" in args else ""
        if "down" in args:
            self.downs.append(project)
        elif "submit" in args:
            job = kwargs.get("stdin_text")
            assert isinstance(job, str)
            self.submitted.append(json.loads(job)["id"])
        elif "status" in args:
            service = args[args.index("status") - 2]
            name = service.removeprefix("outrider-")
            ids = [job_id for job_id in self.submitted if job_id.endswith(f"-{name}")]
            state = "running" if time.monotonic() < self.running_until else "completed"
            return runner.RunResult(
                ok=True, stdout=json.dumps({"job_id": ids[-1], "state": state, "phase": "x"})
            )
        elif "findings" in args:
            return runner.RunResult(ok=True, stdout="null")
        return runner.RunResult(ok=True)


def write_expectations(root: Path, names: Sequence[str]) -> None:
    for name in names:
        expect = root / scanners.DIR / name / contract.EXPECT_FILE
        expect.parent.mkdir(parents=True)
        expect.write_text("[safe]\nrules = []\n\n[attack]\nrules = []\n", encoding="utf-8")


@pytest.fixture
def restore_signals() -> Iterator[None]:
    """Give the test's process back the handlers it had before
    container.stop_on_signals."""
    kept = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGHUP)}
    yield
    for signum, handler in kept.items():
        signal.signal(signum, handler)


@pytest.mark.usefixtures("restore_signals")
@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_ctrl_c_stops_every_scanner_within_a_poll_and_takes_its_stack_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, signum: signal.Signals
) -> None:
    # Ctrl-C reaches the main thread alone. Each scanner's thread must stop
    # waiting on its job at once, skip its next level, and take its stack
    # down, or the run keeps going unseen. The jobs here would run 12 s, past
    # two of the contract's 5 s polls. docker stop's SIGTERM and a closed
    # terminal's SIGHUP take the same path inside the build container.
    container.stop_on_signals()
    stub_contract_setup(monkeypatch)
    names = ["nuclei", "testssl", "zap"]
    write_expectations(tmp_path, names)
    docker = FakeDocker(running_until=time.monotonic() + 12)
    monkeypatch.setattr(runner, "run", docker.run)
    # Sent to the process, as docker run hands it on, so the main thread gets
    # it. Cancelled however the run ends, so a run that ends before the
    # signal cannot interrupt a later test.
    interrupt = threading.Timer(1.0, os.kill, (os.getpid(), signum))
    started = time.monotonic()
    interrupt.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            contract.run_contract(tmp_path, "test", names)
    finally:
        interrupt.cancel()
    assert time.monotonic() - started < WITHIN_A_POLL_S
    assert sorted(project.split("-")[2] for project in docker.downs) == sorted(names)
    assert sorted(docker.submitted) == sorted(f"1-{name}" for name in names)


def test_contract_errors_name_the_stack(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Every scanner's stack runs at once, so an error names the stack it
    # came from.
    stub_contract_setup(monkeypatch)
    write_expectations(tmp_path, ["zap"])
    docker = FakeDocker(running_until=0)
    docker.failing = "_scope:/scope"
    monkeypatch.setattr(runner, "run", docker.run)
    assert contract.run_contract(tmp_path, "test", ["zap"]) is False
    [project] = docker.downs
    assert f"cannot write the safe scope of {project}" in capsys.readouterr().err
