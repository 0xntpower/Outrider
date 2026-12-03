"""The command registry: one table drives help, parsing and dispatch.

Every make.py command is declared exactly once as a CommandSpec in GROUPS. The
help screen, the argparse subparsers, the dispatch table and the typo
suggestions are all derived from it, so adding a command means one spec here
and its handler.

Imported on the host for help and typo suggestions, so it stays on the
standard library and Python 3.11.
"""

from __future__ import annotations

import argparse
import difflib
import shutil
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, NoReturn

from . import container, contract, images, output, release, runner, scanners, smoke, targets
from .commands import gate as gate_commands

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    ConfigureFn = Callable[[argparse.ArgumentParser], None]
    HandlerFn = Callable[[Path, argparse.Namespace], int]


class _OutriderParser(argparse.ArgumentParser):
    """ArgumentParser that shows a styled error instead of argparse's usage dump."""

    def error(self, message: str) -> NoReturn:
        print(
            f"\n  {output.c(output.Color.RED, 'error')}: {message}\n"
            f"  Run {output.c(output.Color.WHITE, 'make.py -h')} for available commands.\n",
            file=sys.stderr,
        )
        sys.exit(2)


@dataclass(frozen=True, slots=True)
class CommandSpec:
    """One CLI command: its help-screen row, parser wiring and handler.

    A host command runs on the host's Python instead of in the build container,
    for work the container cannot do on itself, such as removing the volumes it
    has mounted. A docker command gets the host's Docker socket in the build
    container, and no other command does.
    """

    name: str
    summary: str  # help-screen description
    handler: HandlerFn
    display: str = ""  # help-screen command form, defaults to name
    configure: ConfigureFn | None = None  # adds the subparser's arguments
    host: bool = False
    docker: bool = False

    @property
    def shown(self) -> str:
        """The command form rendered in the help screen."""
        return self.display or self.name


_DOCKER_TIMEOUT_S = 120.0
_ALL_SCANNERS = "all"


def _cmd_list(_root: Path, _args: argparse.Namespace) -> int:
    """Print every gate target."""
    output.header("Outrider Targets")
    fmt = "  {:<12} {:<8} {}"
    print(fmt.format("NAME", "KIND", "PATH"))
    for target in targets.TARGETS:
        print(fmt.format(target.name, target.kind, target.path))
    return 0


def _remove(root: Path, cmd: list[str], what: str) -> bool:
    """Run one docker removal, say what happened, and report success."""
    removed = runner.run(cmd, cwd=root, timeout_s=_DOCKER_TIMEOUT_S)
    if removed.ok:
        output.detail(f"removed {what}")
    else:
        output.error(f"cannot remove {what}", removed.combined)
    return removed.ok


def _cmd_clean(root: Path, args: argparse.Namespace) -> int:
    """Remove _dist/, this user's cache volumes and the node_modules volume of
    every checkout, and with --all the build image.

    A volume a running make.py has mounted cannot go, and is reported.
    """
    output.header("Outrider Clean")
    remove_image: bool = args.all
    removed_any = False
    ok = True

    dist = root / "_dist"
    if dist.exists():
        try:
            shutil.rmtree(dist)
        except OSError as exc:
            output.error(f"cannot remove {dist}", str(exc))
            ok = False
        else:
            output.detail(f"removed {dist}")
            removed_any = True

    ls_volumes = ["docker", "volume", "ls", "--quiet"]
    listed = runner.run(ls_volumes, cwd=root, timeout_s=_DOCKER_TIMEOUT_S)
    if not listed.ok:
        output.error("cannot list docker volumes", listed.combined)
        return 1
    present = sorted(set(listed.stdout.split()))
    user = container.host_user()
    caches = {container.volume_name(base, user) for base, _path in container.CACHE_VOLUMES}
    # Every checkout's node_modules volume goes too, not only this one's.
    doomed = [n for n in present if n in caches or container.is_node_modules_volume(n, user)]
    for name in doomed:
        removed_any = True
        ok = _remove(root, ["docker", "volume", "rm", name], f"volume {name}") and ok

    if remove_image:
        image = runner.run(
            ["docker", "image", "ls", "--quiet", container.BUILD_IMAGE],
            cwd=root,
            timeout_s=_DOCKER_TIMEOUT_S,
        )
        if not image.ok:
            output.error(f"cannot look up {container.BUILD_IMAGE}", image.combined)
            ok = False
        elif image.stdout.strip():
            removed_any = True
            rm_image = ["docker", "image", "rm", container.BUILD_IMAGE]
            ok = _remove(root, rm_image, container.BUILD_IMAGE) and ok

    if not removed_any:
        output.detail("nothing to clean")
    return 0 if ok else 1


def _configure_clean(p: argparse.ArgumentParser) -> None:
    p.add_argument("--all", action="store_true", help=f"Also remove {container.BUILD_IMAGE}")


def _cmd_images(root: Path, args: argparse.Namespace) -> int:
    """Build every image into the local daemon, tagged the version alone."""
    output.header("Outrider Images")
    version: str = args.version
    commit: str = args.commit
    return 0 if images.build_images(root, version, commit) else 1


def _configure_images(p: argparse.ArgumentParser) -> None:
    p.add_argument("--version", required=True, help="The version to tag and stamp, as in VERSION")
    p.add_argument("--commit", default="HEAD", help="The commit to stamp (default: HEAD)")


def _cmd_smoke(root: Path, args: argparse.Namespace) -> int:
    """Start compose.yaml's set from the local images, check it is healthy, and
    run a Safe scan of the test target through it."""
    output.header("Outrider Smoke")
    version: str = args.version
    return 0 if smoke.run_smoke(root, version, smoke.TIMEOUT_S) else 1


def _configure_smoke(p: argparse.ArgumentParser) -> None:
    p.add_argument("--version", required=True, help="The image tag to start, as `images` built it")


def _cmd_scanners(root: Path, args: argparse.Namespace) -> int:
    """Run the contract tests of one bundled scanner, or of all of them."""
    output.header("Outrider Scanner Tests")
    try:
        bundled = [pin.name for pin in scanners.load(root)]
    except (OSError, ValueError) as exc:
        output.error(f"cannot read {scanners.MANIFEST}", str(exc))
        return 1
    if not bundled:
        output.detail(f"no scanner is bundled yet, {scanners.MANIFEST} has no entries")
        return 0
    name: str = args.name
    if name != _ALL_SCANNERS and name not in bundled:
        output.error(
            f"{scanners.MANIFEST} has no scanner {name}", f"scanners: {', '.join(bundled)}"
        )
        return 2
    version: str | None = args.version
    if version is None:
        try:
            version = (root / release.VERSION_FILE).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            output.error(f"cannot read {release.VERSION_FILE}", str(exc))
            return 1
    names = bundled if name == _ALL_SCANNERS else [name]
    return 0 if contract.run_contract(root, version, names) else 1


def _configure_scanners(p: argparse.ArgumentParser) -> None:
    p.add_argument("action", choices=["test"], help="test: run the contract tests")
    p.add_argument("name", help=f"A scanner in {scanners.MANIFEST}, or {_ALL_SCANNERS}")
    p.add_argument(
        "--version", help="The image tag to test, as `images` built it (default: VERSION)"
    )


def _cmd_release_check(root: Path, _args: argparse.Namespace) -> int:
    """Check that VERSION can be released: above every tag, with notes."""
    output.header("Outrider Release Check")
    return 0 if release.check(root) else 1


def _cmd_release_notes(root: Path, args: argparse.Namespace) -> int:
    """Print a version's CHANGELOG.md notes, the GitHub Release's body. No
    header: stdout is the notes alone."""
    version: str | None = args.version
    return 0 if release.print_notes(root, version) else 1


def _configure_release_notes(p: argparse.ArgumentParser) -> None:
    p.add_argument("--version", help="The version whose notes to print (default: VERSION)")


GROUPS: tuple[tuple[str, tuple[CommandSpec, ...]], ...] = (
    (
        "Gate",
        (
            CommandSpec(
                name="check",
                display="check [target]",
                summary="Every gate step of the target (default: all)",
                configure=gate_commands.configure_target,
                handler=gate_commands.cmd_check,
            ),
            CommandSpec(
                name="lint",
                display="lint [target]",
                summary="The lint steps only",
                configure=gate_commands.configure_target,
                handler=gate_commands.cmd_lint,
            ),
            CommandSpec(
                name="test",
                display="test [target]",
                summary="The test steps only",
                configure=gate_commands.configure_target,
                handler=gate_commands.cmd_test,
            ),
            CommandSpec(
                name="build",
                display="build [target]",
                summary="The build steps only",
                configure=gate_commands.configure_target,
                handler=gate_commands.cmd_build,
            ),
            CommandSpec(
                name="pins",
                summary="Check every pin against tools/make/tool-versions.env",
                handler=gate_commands.cmd_pins,
            ),
            CommandSpec(
                name="pin-images",
                display="pin-images [KEY ...]",
                summary="Move image digests to what their tags name now",
                configure=gate_commands.configure_pin_images,
                handler=gate_commands.cmd_pin_images,
                docker=True,
            ),
        ),
    ),
    (
        "Images",
        (
            CommandSpec(
                name="images",
                display="images --version <v> [--commit <sha>]",
                summary="Build every image into the local daemon, tagged <v> alone",
                configure=_configure_images,
                handler=_cmd_images,
                docker=True,
            ),
            CommandSpec(
                name="smoke",
                display="smoke --version <v>",
                summary="Start compose.yaml's set from the <v> images and scan the test target",
                configure=_configure_smoke,
                handler=_cmd_smoke,
                docker=True,
            ),
            CommandSpec(
                name="scanners",
                display="scanners test <name|all> [--version <v>]",
                summary="Run a scanner's contract tests on the <v> images (default: VERSION)",
                configure=_configure_scanners,
                handler=_cmd_scanners,
                docker=True,
            ),
        ),
    ),
    (
        "Release",
        (
            CommandSpec(
                name="release-check",
                summary="Check VERSION is above every tag and has CHANGELOG.md notes",
                handler=_cmd_release_check,
            ),
            CommandSpec(
                name="release-notes",
                display="release-notes [--version <v>]",
                summary="Print the CHANGELOG.md notes of <v> (default: VERSION)",
                configure=_configure_release_notes,
                handler=_cmd_release_notes,
            ),
        ),
    ),
    (
        "Utilities",
        (
            CommandSpec(
                name="list",
                summary="List the gate targets",
                handler=_cmd_list,
            ),
            CommandSpec(
                name="clean",
                display="clean [--all]",
                summary="Remove _dist/ and the cache volumes (--all: the build image too)",
                configure=_configure_clean,
                handler=_cmd_clean,
                host=True,
            ),
        ),
    ),
)

_SPECS: tuple[CommandSpec, ...] = tuple(spec for _, specs in GROUPS for spec in specs)

COMMAND_NAMES: tuple[str, ...] = tuple(spec.name for spec in _SPECS)

# Commands make.py runs on the host instead of in the build container.
HOST_COMMANDS: frozenset[str] = frozenset(spec.name for spec in _SPECS if spec.host)

# Commands whose build container gets the host's Docker socket.
DOCKER_COMMANDS: frozenset[str] = frozenset(spec.name for spec in _SPECS if spec.docker)

_SPEC_BY_NAME: dict[str, CommandSpec] = {spec.name: spec for spec in _SPECS}

# Spaces between the widest command form and its summary.
_CMD_COL_GAP = 2

_SUGGEST_CUTOFF = 0.6


def print_help() -> None:
    """Print grouped, colored help."""
    print()
    print(f"  {output.bold('Outrider Build CLI')}")
    print()
    print(f"  {output.c(output.Color.GRAY, 'Usage:')} make.py <command> [options]")
    print()
    width = max(len(spec.shown) for spec in _SPECS) + _CMD_COL_GAP
    for group_name, specs in GROUPS:
        print(f"  {output.c(output.Color.CYAN, group_name)}")
        for spec in specs:
            print(f"    {spec.shown:<{width}}{output.c(output.Color.GRAY, spec.summary)}")
        print()
    names = ", ".join([*(target.name for target in targets.TARGETS), targets.ALL])
    print(f"  {output.c(output.Color.GRAY, 'Targets:')} {names}")
    print()
    hint = f"make.py {output.c(output.Color.WHITE, '<command>')} -h"
    print(f"  Run {hint} for command-specific options.")
    print()


def suggest_command(name: str) -> NoReturn:
    """Print a 'did you mean?' message for a misspelled command and exit 2."""
    matches = difflib.get_close_matches(name, COMMAND_NAMES, n=3, cutoff=_SUGGEST_CUTOFF)
    print()
    print(f"  {output.c(output.Color.RED, 'error')}: unknown command '{output.bold(name)}'")
    if matches:
        print()
        label = "Did you mean this?" if len(matches) == 1 else "Did you mean one of these?"
        print(f"  {label}")
        for match in matches:
            print(f"    {output.c(output.Color.GREEN, match)}")
    else:
        print(f"  Run {output.c(output.Color.WHITE, 'make.py -h')} for available commands.")
    print()
    sys.exit(2)


def build_parser() -> _OutriderParser:
    """Construct the argument parser with every registered command."""
    parser = _OutriderParser(prog="make.py", add_help=False)
    sub = parser.add_subparsers(dest="command", required=True)
    for spec in _SPECS:
        p = sub.add_parser(spec.name, help=spec.summary)
        if spec.configure is not None:
            spec.configure(p)
    return parser


def main(repo_root: Path) -> int:
    """Parse sys.argv and dispatch to the matching command handler."""
    args = build_parser().parse_args()
    command: str = args.command
    return _SPEC_BY_NAME[command].handler(repo_root, args)
