"""make.py smoke: start the whole set from compose.yaml with the images just
built, with the test target beside it, and prove it healthy at the version
they were built as.

It runs as a test stack (teststack), which keeps it apart from a live install
on the same daemon, and keeps its data in a named volume of its own instead of
./data.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
from functools import partial
from typing import TYPE_CHECKING

from . import output, teststack

if TYPE_CHECKING:
    from pathlib import Path

PROJECT_PREFIX = "outrider-smoke-"
# OUTRIDER_DATA names this volume, which the override declares. A source with
# no slash is a named volume to compose, so ./data is never touched.
DATA_VOLUME = "smoke-data"
# How long `make.py smoke` waits for every service to report healthy.
TIMEOUT_S = teststack.UP_TIMEOUT_S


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
    """Build the test target, bring compose.yaml's set up from the local
    images tagged version, wait up to timeout_s for every service to be
    healthy, and check that /healthz reports version. Reports whether all of
    it passed. Whatever happens, the stack is taken down with its volumes
    before this returns."""
    if not teststack.build_testtarget(root):
        return False
    return teststack.run_stack(
        root,
        PROJECT_PREFIX,
        {"OUTRIDER_VERSION": version, "OUTRIDER_DATA": DATA_VOLUME},
        partial(_check_version, version=version),
        extra_volumes=(DATA_VOLUME,),
        wait_s=timeout_s,
    )


def _check_version(stack: teststack.Stack, *, version: str) -> bool:
    """Check the version the server reports. A failure is reported with what
    the server said."""
    server = teststack.SERVER
    probe = stack.compose(["exec", "-T", server, "/outrider", "healthcheck"])
    if not probe.ok:
        output.error(f"{server}'s healthcheck failed", probe.combined)
        return False
    try:
        reported = parse_health(probe.stdout)
    except ValueError as exc:
        output.error(f"{server}'s /healthz cannot be read", str(exc))
        return False
    if reported != version:
        output.error(f"{server} reports version {reported}, expected {version}")
        return False
    output.detail(f"healthy at {reported}")
    return True
