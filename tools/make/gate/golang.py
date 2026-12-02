"""The server gate: vet, build, golangci-lint, tests with -race, govulncheck
and nilaway over the Go module at src/server.

golangci-lint finds .golangci.yml at the repo root by walking up from the
module, and the strictness lives there. This module only says what runs, in
what order, and in which phase. Every tool is the build image's pinned copy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .. import runner
from ..results import TaskResult

if TYPE_CHECKING:
    from pathlib import Path

    from .engine import Phase, Step

# Far past a full run on cold caches, where go test -race first compiles the
# race-instrumented standard library. A step still going then is hung, not slow.
_STEP_TIMEOUT_S = 600.0

# -include-pkgs scopes the analysis to the module's own packages, nilaway's
# documented first-party setup. Unscoped, it traces into the standard library
# and reports http.Client.Do's response as possibly nil after the error check
# that rules it out (nilaway issue 126). A nil flow inside the module is still
# reported. -pretty-print=false keeps colour codes out of the gate's excerpt.
_NILAWAY = ["nilaway", "-pretty-print=false", "-include-pkgs=outrider", "./..."]


def steps(module: Path) -> list[tuple[Phase, Step]]:
    """go vet, go build, golangci-lint, go test -race, govulncheck and nilaway,
    each over ./... in module. The build step is the build phase and the test
    step the test phase. The rest are static analysis, the lint phase."""

    def tool(label: str, argv: list[str]) -> Step:
        def run() -> TaskResult:
            return TaskResult.from_run(
                runner.run(argv, cwd=module, timeout_s=_STEP_TIMEOUT_S), label
            )

        return label, run

    return [
        ("lint", tool("go vet", ["go", "vet", "./..."])),
        ("build", tool("go build", ["go", "build", "./..."])),
        ("lint", tool("golangci-lint", ["golangci-lint", "run", "./..."])),
        ("test", tool("go test -race", ["go", "test", "-race", "./..."])),
        ("lint", tool("govulncheck", ["govulncheck", "./..."])),
        ("lint", tool("nilaway", _NILAWAY)),
    ]
