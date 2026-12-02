"""Gate commands: check, lint, test, build, pins and pin-images."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from .. import gate, imagedigests, output, targets, toolversions
from ..gate import engine, repo

if TYPE_CHECKING:
    import argparse
    from collections.abc import Sequence
    from pathlib import Path

    from ..gate.engine import Phase


_TARGET_NAMES = ", ".join([*(t.name for t in targets.TARGETS), targets.ALL])


def configure_target(p: argparse.ArgumentParser) -> None:
    """The optional target every gate command takes."""
    p.add_argument("target", nargs="?", default=targets.ALL, help=f"One of {_TARGET_NAMES}")


def _run_gate(root: Path, name: str, phase: Phase | None, noun: str) -> int:
    """Run phase (every phase when None) of every target name stands for, in
    gate order.

    A target whose sources do not exist yet is skipped and named in the
    verdict, which then never reads ALL <noun> PASSED.
    """
    selected = targets.resolve(name)
    if selected is None:
        output.error(f"unknown target '{name}'", f"targets: {_TARGET_NAMES}")
        return 2
    output.header(f"Outrider {noun.title()}: {name}")
    start = time.monotonic()
    failed: list[str] = []
    skipped: list[str] = []
    for target in selected:
        reason = gate.skip_reason(root, target)
        if reason is not None:
            engine.print_skipped(target, reason)
            skipped.append(f"{target.name} ({reason})")
        elif not engine.run_target(target, gate.steps_for(root, target, phase)):
            failed.append(target.name)
    engine.print_summary(noun, failed, skipped, time.monotonic() - start)
    return 1 if failed else 0


def cmd_check(root: Path, args: argparse.Namespace) -> int:
    """Every step of every selected target."""
    target: str = args.target
    return _run_gate(root, target, None, "CHECKS")


def cmd_lint(root: Path, args: argparse.Namespace) -> int:
    """The lint steps of the selected targets."""
    target: str = args.target
    return _run_gate(root, target, "lint", "LINT STEPS")


def cmd_test(root: Path, args: argparse.Namespace) -> int:
    """The test steps of the selected targets."""
    target: str = args.target
    return _run_gate(root, target, "test", "TESTS")


def cmd_build(root: Path, args: argparse.Namespace) -> int:
    """The build steps of the selected targets."""
    target: str = args.target
    return _run_gate(root, target, "build", "BUILD STEPS")


def cmd_pins(root: Path, _args: argparse.Namespace) -> int:
    """The pins check alone, the step the repo target runs first."""
    output.header("Outrider Pins")
    result = repo.pins(root)
    if not result.ok:
        output.error(f"pins differ from {toolversions.MANIFEST}", result.error_output)
        return 1
    output.detail(f"every pin matches {toolversions.MANIFEST}")
    return 0


def configure_pin_images(p: argparse.ArgumentParser) -> None:
    """The optional image keys pin-images takes."""
    p.add_argument("keys", nargs="*", metavar="KEY", help="An _IMAGE key (default: every one)")


def cmd_pin_images(root: Path, args: argparse.Namespace) -> int:
    """Move each image key's digest to the one its tag names now, and every
    reference with it."""
    output.header("Outrider Pin Images")
    keys: list[str] = args.keys
    try:
        moved = imagedigests.pin_images(
            root, keys or None, lambda ref: imagedigests.docker_digest(root, ref)
        )
    except imagedigests.PinImagesError as exc:
        _report_moved(root, exc.changed)
        output.error("cannot pin every image", str(exc))
        return 1
    if not moved:
        output.detail("no digest moved")
    _report_moved(root, moved)
    return 0


def _report_moved(root: Path, moved: Sequence[str]) -> None:
    manifest = toolversions.load_tool_versions(root)
    for key in moved:
        output.detail(f"{key} moved to {manifest[key]}")
