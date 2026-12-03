import itertools

import pytest

from tools.make import smoke, teststack

SUBNETS = teststack.Subnets(default="10.236.3.0/24", scan="10.236.4.0/24", outbound="10.236.5.0/24")
LABEL = '    labels:\n      outrider-ci-run: "42-1"\n'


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
    networks = ("default", "scan", "outbound")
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
