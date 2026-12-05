import ipaddress
import random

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
