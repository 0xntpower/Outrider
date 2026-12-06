import ipaddress
import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tools.make import teststack

# Each network is a /24.
PER_NETWORK = 24
SUBNETS = teststack.Subnets(default="10.236.3.0/24", scan="10.236.4.0/24", outbound="10.236.5.0/24")


@given(st.randoms(use_true_random=False))
def test_pick_subnets_stays_in_range_and_is_consecutive(rng: random.Random) -> None:
    picked = teststack.pick_subnets(rng)
    test_range = ipaddress.IPv4Network(teststack.TEST_RANGE)
    nets = [ipaddress.IPv4Network(n) for n in (picked.default, picked.scan, picked.outbound)]
    assert all(net.prefixlen == PER_NETWORK and net.subnet_of(test_range) for net in nets)
    third = [net.network_address.packed[2] for net in nets]
    # Slot k of 84 is 10.236.(3k).0/24 and the two /24s after it.
    assert third[0] % 3 == 0
    assert third[0] <= 3 * 83
    assert third == [third[0], third[0] + 1, third[0] + 2]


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
        '      OUTRIDER_EGRESS_TEST_ALLOW_CIDR: "10.236.5.0/24"\n'
        "  testtarget:\n"
        "    container_name: testtarget-outrider-smoke-ab12\n"
        f"{common}"
        "    image: outrider-testtarget:local\n"
        "    networks:\n"
        "      outbound:\n"
        "        aliases:\n"
        "          - testtarget\n"
        "networks:\n"
        "  default:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.3.0/24"\n'
        f"{label}"
        "  scan:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.4.0/24"\n'
        f"{label}"
        "  outbound:\n"
        "    ipam:\n"
        "      config:\n"
        '        - subnet: "10.236.5.0/24"\n'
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
