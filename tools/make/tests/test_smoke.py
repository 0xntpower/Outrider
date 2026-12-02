import pytest

from tools.make import smoke


def test_smoke_override_renames_every_service_and_drops_ports() -> None:
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"])
    assert "container_name: outrider-outrider-smoke-ab12" in doc
    assert "ports: !reset []" in doc
    assert "container_name: outrider\n" not in doc


def test_smoke_override_carries_the_ci_run_and_cgroup_when_set() -> None:
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"], ci_run="42-1", cgroup="/ci")
    assert 'outrider-ci-run: "42-1"' in doc
    assert 'cgroup_parent: "/ci"' in doc


def test_smoke_override_leaves_the_ci_run_and_cgroup_out_when_unset() -> None:
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"])
    assert "outrider-ci-run" not in doc
    assert "cgroup_parent" not in doc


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
