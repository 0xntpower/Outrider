"""make.py smoke: start the whole set from compose.yaml with the images just
built, and prove it healthy at the version they were built as.

The release smoke runs on a host that also runs the real install (Beast), so
it never touches that stack. It runs as a project of its own with its own
container names and no published ports, keeps its data in a named volume of
its own instead of ./data, and reads an empty env file, so a local .env cannot
reach it. It never pulls: a missing local image fails the run rather than
testing the registry's copy. It always ends with `down -v`.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from . import container, output, runner

if TYPE_CHECKING:
    from collections.abc import Sequence

COMPOSE_FILE = "compose.yaml"
PROJECT_PREFIX = "outrider-smoke-"
# The service whose healthcheck prints /healthz, and so the version.
SERVER = "outrider"
# OUTRIDER_DATA names this volume, which the override declares. A source with
# no slash is a named volume to compose, so ./data is never touched.
DATA_VOLUME = "smoke-data"
# How long `make.py smoke` waits for every service to report healthy.
TIMEOUT_S = 180.0

_PROJECT_HEX_BYTES = 4
_DOCKER_TIMEOUT_S = 120.0


def smoke_override(
    project: str, services: Sequence[str], *, ci_run: str = "", cgroup: str = ""
) -> str:
    """The compose override that lets project run beside a live install: each
    service named <service>-<project>, publishing no port and never restarted,
    and the data volume declared.

    No restart policy: compose.yaml's would bring a hard-killed smoke run
    back with the daemon. ci_run, when not empty, labels every container, the
    default network and the data volume with the CI run whose cleanup removes
    them if the run is cancelled. cgroup, when not empty, is the parent cgroup
    every container goes under. Both are what make.py gives every container
    it starts.
    """
    # A JSON string is a valid YAML scalar, quoted, so neither value can be
    # read as a number or break the document.
    label = ["    labels:", f"      {container.CI_RUN_LABEL}: {json.dumps(ci_run)}"]
    lines = ["services:"]
    for service in services:
        lines += [
            f"  {service}:",
            f"    container_name: {service}-{project}",
            "    ports: !reset []",
            '    restart: "no"',
        ]
        if cgroup:
            lines.append(f"    cgroup_parent: {json.dumps(cgroup)}")
        if ci_run:
            lines += label
    if ci_run:
        lines += ["networks:", "  default:", *label, "volumes:", f"  {DATA_VOLUME}:", *label]
    else:
        lines += ["volumes:", f"  {DATA_VOLUME}: {{}}"]
    return "\n".join(lines) + "\n"


def parse_health(body: str) -> str:
    """The version a /healthz body reports.

    Raises:
        ValueError: body is not a JSON object with status "ok" and a
            non-empty version string. The message quotes it.
    """
    try:
        doc: object = json.loads(body)
    except json.JSONDecodeError as exc:
        msg = f"/healthz answered no JSON: {body.strip()!r}"
        raise ValueError(msg) from exc
    match doc:
        case {"status": "ok", "version": str() as version} if version:
            return version
        case {"status": "ok"}:
            msg = f"/healthz reports no version: {body.strip()}"
        case _:
            msg = f"/healthz does not report status ok: {body.strip()}"
    raise ValueError(msg)


def run_smoke(root: Path, version: str, timeout_s: float) -> bool:
    """Bring compose.yaml's set up from the local images tagged version,
    wait up to timeout_s for every service to be healthy, and check that
    /healthz reports version. Reports whether all of it passed. Whatever
    happens, the project is taken down with its volumes before this returns.
    """
    project = f"{PROJECT_PREFIX}{secrets.token_hex(_PROJECT_HEX_BYTES)}"
    output.detail(f"project {project}")
    with tempfile.TemporaryDirectory(prefix="outrider-smoke-") as scratch:
        env_file = Path(scratch, "empty.env")
        env_file.touch()
        compose = ["docker", "compose", "--project-name", project, "--env-file", str(env_file)]
        compose += ["-f", str(root / COMPOSE_FILE)]
        # Without the smoke settings: OUTRIDER_DATA names a volume only the
        # override, not written yet, declares.
        listed = runner.run(
            [*compose, "config", "--services"], cwd=root, timeout_s=_DOCKER_TIMEOUT_S
        )
        if not listed.ok:
            output.error(f"cannot read the services of {COMPOSE_FILE}", listed.combined)
            return False
        override = Path(scratch, "smoke.override.yaml")
        override.write_text(
            smoke_override(
                project,
                listed.stdout.split(),
                ci_run=os.environ.get(container.CI_RUN_VAR, "").strip(),
                cgroup=os.environ.get(container.CGROUP_PARENT_VAR, "").strip(),
            ),
            encoding="utf-8",
        )
        compose += ["-f", str(override)]
        try:
            healthy = _up_and_check(root, compose, version, timeout_s)
        finally:
            down = _compose(root, [*compose, "down", "--volumes", "--remove-orphans"], version)
            if down.ok:
                output.detail(f"removed {project}")
            else:
                output.error(f"cannot take {project} down, remove it by hand", down.combined)
        return healthy and down.ok


def _compose(
    root: Path, argv: Sequence[str], version: str, timeout_s: float = _DOCKER_TIMEOUT_S
) -> runner.RunResult:
    """Run one docker compose command with the smoke run's settings in its
    environment, which outrank the empty env file: the image tag and the
    data volume."""
    env = {"OUTRIDER_VERSION": version, "OUTRIDER_DATA": DATA_VOLUME}
    return runner.run(argv, cwd=root, timeout_s=timeout_s, env=env)


def _up_and_check(root: Path, compose: Sequence[str], version: str, timeout_s: float) -> bool:
    """Start the set, wait for it to be healthy, and check the version the
    server reports. A failure is reported with what compose and the
    containers said."""
    wait = str(max(1, round(timeout_s)))
    up = _compose(
        root,
        [*compose, "up", "--detach", "--wait", "--wait-timeout", wait, "--pull", "never"],
        version,
        timeout_s + _DOCKER_TIMEOUT_S,
    )
    if not up.ok:
        logs = _compose(root, [*compose, "logs", "--no-color"], version)
        output.error("the set did not come up healthy", f"{up.combined}\n{logs.combined}")
        return False
    probe = _compose(root, [*compose, "exec", "-T", SERVER, "/outrider", "healthcheck"], version)
    if not probe.ok:
        output.error(f"{SERVER}'s healthcheck failed", probe.combined)
        return False
    try:
        reported = parse_health(probe.stdout)
    except ValueError as exc:
        output.error(f"{SERVER}'s /healthz cannot be read", str(exc))
        return False
    if reported != version:
        output.error(f"{SERVER} reports version {reported}, expected {version}")
        return False
    output.detail(f"healthy at {reported}")
    return True
