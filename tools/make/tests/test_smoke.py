import pytest

from tools.make import smoke


def test_smoke_override_renames_every_service_and_drops_ports() -> None:
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"])
    assert "container_name: outrider-outrider-smoke-ab12" in doc
    assert "ports: !reset []" in doc
    assert "container_name: outrider\n" not in doc


def test_smoke_override_never_restarts_a_service() -> None:
    # A hard-killed smoke run must not come back with the daemon, as the
    # restart policy compose.yaml gives a real install would make it.
    services = ["outrider", "outrider-zap"]
    doc = smoke.smoke_override("outrider-smoke-ab12", services)
    assert doc.count('\n    restart: "no"\n') == len(services)


def test_smoke_override_carries_the_ci_run_and_cgroup_when_set() -> None:
    # The run's label goes on every container, the default network and the
    # data volume, so a cancelled run's cleanup finds each of them.
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"], ci_run="42-1", cgroup="/ci")
    assert doc == (
        "services:\n"
        "  outrider:\n"
        "    container_name: outrider-outrider-smoke-ab12\n"
        "    ports: !reset []\n"
        '    restart: "no"\n'
        '    cgroup_parent: "/ci"\n'
        "    labels:\n"
        '      outrider-ci-run: "42-1"\n'
        "networks:\n"
        "  default:\n"
        "    labels:\n"
        '      outrider-ci-run: "42-1"\n'
        "volumes:\n"
        "  smoke-data:\n"
        "    labels:\n"
        '      outrider-ci-run: "42-1"\n'
    )


def test_smoke_override_leaves_the_ci_run_and_cgroup_out_when_unset() -> None:
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"])
    assert "outrider-ci-run" not in doc
    assert "cgroup_parent" not in doc
    assert "networks:" not in doc
    assert doc.endswith(f"\nvolumes:\n  {smoke.DATA_VOLUME}: {{}}\n")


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
