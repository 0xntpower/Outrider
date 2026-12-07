import ipaddress
import random
from collections.abc import Sequence
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tools.make import runner, teststack
from tools.make.tests.overridedoc import entry

# Each network is a /24.
PER_NETWORK = 24
SUBNETS = teststack.Subnets(
    default="10.236.10.0/24",
    scan="10.236.11.0/24",
    outbound="10.236.12.0/24",
    tor_link="10.236.13.0/24",
    tor_out="10.236.14.0/24",
)


@given(st.randoms(use_true_random=False))
def test_pick_subnets_gives_five_consecutive_networks(rng: random.Random) -> None:
    picked = teststack.pick_subnets(rng)
    test_range = ipaddress.IPv4Network(teststack.TEST_RANGE)
    subnets = (picked.default, picked.scan, picked.outbound, picked.tor_link, picked.tor_out)
    nets = [ipaddress.IPv4Network(n) for n in subnets]
    assert all(net.prefixlen == PER_NETWORK and net.subnet_of(test_range) for net in nets)
    third = [net.network_address.packed[2] for net in nets]
    # Slot k of 51 is 10.236.(5k).0/24 and the four /24s after it.
    assert third[0] % 5 == 0
    assert third[0] <= 5 * 50
    assert third == list(range(third[0], third[0] + 5))


def test_override_renames_services_drops_ports_and_pins_subnets() -> None:
    doc = teststack.override(
        "outrider-smoke-ab12",
        ["outrider", "outrider-egress"],
        SUBNETS,
        volumes=["scope", "egress-log"],
        ci_run="42-1",
        cgroup="/ci",
    )
    label = '    labels:\n      outrider-ci-run: "42-1"\n'
    common = '    ports: !reset []\n    restart: "no"\n    cgroup_parent: "/ci"\n' + label
    assert doc == (
        "services:\n"
        "  outrider:\n"
        "    container_name: outrider-outrider-smoke-ab12\n"
        f"{common}"
        "    environment:\n"
        '      OUTRIDER_HOSTS: "outrider:8730"\n'
        '      OUTRIDER_TEST_REQUESTS_PER_SECOND: "500"\n'
        "  outrider-egress:\n"
        "    container_name: outrider-egress-outrider-smoke-ab12\n"
        f"{common}"
        "    environment:\n"
        '      OUTRIDER_EGRESS_TEST_ALLOW_CIDR: "10.236.12.0/24"\n'
        "  testtarget:\n"
        "    container_name: testtarget-outrider-smoke-ab12\n"
        f"{common}"
        "    image: outrider-testtarget:local\n"
        "    networks:\n"
        "      outbound:\n"
        "        aliases:\n"
        "          - testtarget\n"
        "      tor-out:\n"
        '        ipv4_address: "10.236.14.10"\n'
        "        aliases:\n"
        "          - testtarget\n"
        "networks:\n"
        "  default:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.10.0/24"\n'
        f"{label}"
        "  scan:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.11.0/24"\n'
        f"{label}"
        "  outbound:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.12.0/24"\n'
        f"{label}"
        "  tor-link:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.13.0/24"\n'
        f"{label}"
        "  tor-out:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.14.0/24"\n'
        f"{label}"
        "volumes:\n"
        "  scope:\n"
        f"{label}"
        "  egress-log:\n"
        f"{label}"
    )


def test_override_without_ci_run_declares_volumes_bare_and_leaves_outrider_out() -> None:
    doc = teststack.override(
        "outrider-contract-ab12", ["outrider-egress"], SUBNETS, volumes=["scope", "egress-log"]
    )
    assert "outrider-ci-run" not in doc
    assert "cgroup_parent" not in doc
    assert "OUTRIDER_HOSTS" not in doc
    assert "  testtarget:\n" in doc
    assert doc.endswith("\nvolumes:\n  scope: {}\n  egress-log: {}\n")


def test_override_without_volumes_has_no_volumes_section() -> None:
    doc = teststack.override("outrider-smoke-ab12", ["outrider"], SUBNETS, volumes=[])
    assert "volumes:" not in doc


TOR_SERVICES = ["outrider", "outrider-egress", "outrider-egress-tor", "outrider-tor"]


def test_override_replaces_outrider_tor_with_the_fake() -> None:
    doc = teststack.override("outrider-smoke-ab12", TOR_SERVICES, SUBNETS, volumes=[])
    tor = entry(doc, teststack.TOR)
    assert tor == (
        "    container_name: outrider-tor-outrider-smoke-ab12\n"
        "    ports: !reset []\n"
        '    restart: "no"\n'
        "    image: outrider-faketor:local\n"
        "    healthcheck:\n"
        '      test: ["CMD", "python3", "/faketor.py", "healthcheck"]\n'
        "    environment:\n"
        '      OUTRIDER_TOR_SOCKS_ADDRESS: "10.236.13.2"\n'
        '      OUTRIDER_TOR_CLIENT_ADDRESS: "10.236.13.3"\n'
        "    networks:\n"
        "      tor-link:\n"
        '        ipv4_address: "10.236.13.2"\n'
        "      tor-out:\n"
        '        ipv4_address: "10.236.14.2"\n'
    )
    assert teststack.tor_link_address(SUBNETS, 2) == "10.236.13.2"
    assert teststack.tor_link_address(SUBNETS, 3) == "10.236.13.3"
    assert teststack.tor_out_address(SUBNETS) == "10.236.14.2"


def test_override_pins_the_tor_egress_beside_the_fake() -> None:
    doc = teststack.override("outrider-smoke-ab12", TOR_SERVICES, SUBNETS, volumes=[])
    assert entry(doc, teststack.EGRESS_TOR) == (
        "    container_name: outrider-egress-tor-outrider-smoke-ab12\n"
        "    ports: !reset []\n"
        '    restart: "no"\n'
        "    environment:\n"
        '      OUTRIDER_EGRESS_TOR_SOCKS: "10.236.13.2:9050"\n'
        "    networks:\n"
        "      tor-link:\n"
        '        ipv4_address: "10.236.13.3"\n'
    )
    # The direct egress keeps its own setting and no Tor address.
    egress = entry(doc, teststack.EGRESS)
    assert "OUTRIDER_EGRESS_TEST_ALLOW_CIDR" in egress
    assert "tor-link" not in egress


def test_override_puts_the_test_target_on_tor_out() -> None:
    # The fake Tor connects to the host a CONNECT names, so it reaches the
    # test target by the name the scanners use. The target's address is pinned
    # away from the fake's: Docker reserves no pinned address for a container
    # that has not started, and the first dynamic one is the fake's host 2.
    doc = teststack.override("outrider-smoke-ab12", TOR_SERVICES, SUBNETS, volumes=[])
    target = entry(doc, teststack.TESTTARGET)
    assert (
        "      tor-out:\n"
        '        ipv4_address: "10.236.14.10"\n'
        "        aliases:\n"
        "          - testtarget\n"
    ) in target
    assert teststack.tor_out_address(SUBNETS) not in target
    assert '        - subnet: "10.236.14.0/24"\n' in entry(doc, "tor-out")


def test_override_puts_the_fake_and_the_tor_egress_in_the_ci_run() -> None:
    # A cancelled CI run's cleanup finds them by the label, and the memory cap
    # reaches them through the cgroup, as every container make.py starts.
    doc = teststack.override(
        "outrider-smoke-ab12", TOR_SERVICES, SUBNETS, volumes=[], ci_run="42-1", cgroup="/ci"
    )
    in_run = '    cgroup_parent: "/ci"\n    labels:\n      outrider-ci-run: "42-1"\n'
    for service in (teststack.TOR, teststack.EGRESS_TOR):
        assert in_run in entry(doc, service), service
    for network in ("tor-link", "tor-out"):
        assert '      outrider-ci-run: "42-1"\n' in entry(doc, network), network


def test_override_leaves_tor_out_of_a_stack_without_it() -> None:
    doc = teststack.override(
        "outrider-smoke-ab12", ["outrider", "outrider-egress"], SUBNETS, volumes=[]
    )
    assert f"\n  {teststack.TOR}:\n" not in doc
    assert f"\n  {teststack.EGRESS_TOR}:\n" not in doc
    assert teststack.FAKETOR_IMAGE not in doc
    # Every network is still pinned, so the stack never takes a subnet from
    # the daemon's pools.
    for network in ("default", "scan", "outbound", "tor-link", "tor-out"):
        assert "        - subnet: " in entry(doc, network), network


def request(
    method: str, uri: str, *, at: float = 0.0, session: str = "", status: int = 200
) -> teststack.Request:
    return teststack.Request(time=at, method=method, uri=uri, session=session, status=status)


def test_parse_requests_reads_each_line() -> None:
    # Lines as nginx writes them to the request log. The last is a request
    # line nginx could not parse, which it logs empty and answers with 400.
    text = (
        '{"time": 1796509353.558, "method": "POST", "uri": "/contact/send", "session": "", '
        '"status": 200}\n'
        '{"time": 1796509353.808, "method": "GET", "uri": "/contact?a=1", "session": "abc", '
        '"status": 404}\n'
        '{"time": 1796509353.9, "method": "", "uri": "", "session": "", "status": 400}\n'
    )
    assert teststack.parse_requests(text) == [
        request("POST", "/contact/send", at=1796509353.558),
        request("GET", "/contact?a=1", at=1796509353.808, session="abc", status=404),
        request("", "", at=1796509353.9, status=400),
    ]
    assert teststack.parse_requests("") == []


def test_request_path_is_the_path_nginx_routes() -> None:
    # nginx decodes the path and resolves repeated slashes and dot segments
    # before it picks a location, and keeps a trailing slash.
    assert request("GET", "/a?b=c").path() == "/a"
    assert request("GET", "/a").path() == "/a"
    assert request("GET", "//contact//send").path() == "/contact/send"
    assert request("GET", "/contact/./x/../send").path() == "/contact/send"
    assert request("GET", "/%63ontact/send").path() == "/contact/send"
    assert request("GET", "/app/").path() == "/app/"
    assert request("GET", "/").path() == "/"
    # A request line nginx could not parse is logged with no URI.
    assert request("", "").path() == ""


def test_parse_requests_rejects_a_line_that_is_not_a_request() -> None:
    text = (
        '{"time": 1.5, "method": "GET", "uri": "/", "session": "", "status": 200}\n{"time": "x"}\n'
    )
    with pytest.raises(ValueError, match="line 2"):
        teststack.parse_requests(text)


def test_submissions_finds_a_post_and_a_get_with_the_field() -> None:
    # The test target's contact form, posted, and its action requested with
    # its field in the query.
    posted = request("POST", "/contact/send")
    in_query = request("GET", "/contact/send?message=x")
    # Paths nginx routes to the form's action as well.
    spelled = [
        request("POST", "//contact/send"),
        request("POST", "/contact/./send"),
        request("POST", "/%63ontact/send"),
    ]
    requests = [
        request("GET", "/contact/send"),
        posted,
        request("POST", "/search"),
        in_query,
        request("GET", "/contact"),
        *spelled,
    ]
    assert teststack.submissions(requests) == [posted, in_query, *spelled]


def test_submissions_finds_the_account_form_too() -> None:
    # The account form, whose only control is an <input type="submit">,
    # posted, and its action requested with its hidden field in the query.
    posted = request("POST", "/account/delete")
    in_query = request("GET", "/account/delete?confirm=yes")
    requests = [
        request("GET", "/account"),
        request("GET", "/account/delete"),
        posted,
        in_query,
        # The contact form's field on the account form's action is neither.
        request("GET", "/account/delete?message=x"),
    ]
    assert teststack.submissions(requests) == [posted, in_query]


def test_run_stack_gives_work_the_subnets_the_stack_came_up_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The first up meets a network the daemon has, so the stack comes up on
    # the subnets of the retry, which smoke needs to find the fake Tor's
    # address.
    overrides: list[str] = []

    def compose(cmd: Sequence[str], **_kwargs: object) -> runner.RunResult:
        args = list(cmd)
        if "config" in args:
            return runner.RunResult(ok=True, stdout="outrider\n" if "--services" in args else "")
        if "up" in args:
            last_file = len(args) - 1 - args[::-1].index("-f")
            overrides.append(Path(args[last_file + 1]).read_text(encoding="utf-8"))
            if len(overrides) == 1:
                return runner.RunResult(ok=False, stderr="Pool overlaps with other one")
        return runner.RunResult(ok=True)

    seen: list[teststack.Subnets] = []

    def work(stack: teststack.Stack) -> bool:
        seen.append(stack.subnets)
        return True

    monkeypatch.setattr(runner, "run", compose)
    assert teststack.run_stack(tmp_path, "outrider-test-", {}, work)
    [subnets] = seen
    first, retry = overrides
    assert f'- subnet: "{subnets.tor_out}"' in retry
    assert f'- subnet: "{subnets.tor_out}"' not in first


@pytest.mark.parametrize(("overlaps", "came_up", "draws"), [(2, True, 3), (5, False, 5)])
def test_run_stack_draws_new_subnets_until_its_tries_run_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, overlaps: int, came_up: bool, draws: int
) -> None:
    # The contract tests start every scanner's stack at once, so a draw can
    # meet another stack's subnets more than once. Each retry draws subnets
    # not tried yet, and the stack gives up after five draws.
    drawn: list[str] = []

    def compose(cmd: Sequence[str], **_kwargs: object) -> runner.RunResult:
        args = list(cmd)
        if "config" in args:
            return runner.RunResult(ok=True, stdout="outrider\n" if "--services" in args else "")
        if "up" in args:
            last_file = len(args) - 1 - args[::-1].index("-f")
            drawn.append(Path(args[last_file + 1]).read_text(encoding="utf-8"))
            if len(drawn) <= overlaps:
                return runner.RunResult(ok=False, stderr="Pool overlaps with other one")
        return runner.RunResult(ok=True)

    monkeypatch.setattr(runner, "run", compose)
    assert teststack.run_stack(tmp_path, "outrider-test-", {}, lambda _stack: True) == came_up
    assert len(drawn) == draws
    assert len(set(drawn)) == len(drawn)


def test_request_log_errors_name_the_stack(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Every scanner's stack runs at once, so an error names its stack.
    def gone(_cmd: Sequence[str], **_kwargs: object) -> runner.RunResult:
        return runner.RunResult(ok=False, stderr="gone")

    monkeypatch.setattr(runner, "run", gone)
    stack = teststack.Stack(
        root=tmp_path, project="outrider-contract-zap-ab12", argv=(), env={}, subnets=SUBNETS
    )
    assert teststack.read_requests(stack) is None
    assert not teststack.clear_requests(stack)
    err = capsys.readouterr().err
    assert "cannot read the request log of testtarget in outrider-contract-zap-ab12" in err
    assert "cannot clear the request log of testtarget in outrider-contract-zap-ab12" in err
