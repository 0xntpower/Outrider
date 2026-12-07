# HRA — High-Reliability Architecture Standard v1.0

Component-internal architecture rules for the Outrider codebase. HRA governs *where code
lives and who owns state*; HRG/HRP/HRW govern how individual code is written. Like those
standards, HRA is a mandatory rule set, not a guideline. Rules are marked **(M)**
mandatory or **(R)** recommended-with-justification-to-deviate.

Motivating findings (multi-repo architecture review, 2026-06-12): mechanism-shaped
package trees (`http/handlers`, `grpc`, `models`) with no domain layer; core lifecycles
(task, machine, provider claim, analysis run) existing only as SQL guards and callbacks
scattered across 5–8 packages; orchestration functions of 200–700 lines with phases
marked by comments; ~70% structural copy-paste across hypervisor backends; asymmetric
RPC package naming across repos.

---

## §1 Package taxonomy

- **§1.1 (M)** Each component's `internal/` is organized **subsystem-first**:
  `internal/<subsystem>/<concept>`. Subsystems are product vocabulary (`scan`,
  `target`, ...), never mechanisms.
  Canonical per-component maps live in Appendix A.
- **§1.2 (M)** Mechanisms (db, blobstore, pki, config, observability, backup) live in
  `internal/platform/`. A mechanism package must not import a subsystem package.
- **§1.3 (M)** Transport packages (`internal/transport/...`) contain no business logic.
  A handler/RPC method does exactly: decode/validate transport input → call one domain
  API → encode the result. If a transport function needs a transaction, a state
  transition, or a multi-step pipeline, that logic belongs in the domain package it is
  about to call.
- **§1.4 (M)** `cmd/` is a composition root: flag/env parsing, construction, wiring,
  lifecycle. No business decisions. Construction of each subsystem is a named function,
  not an inline block.
- **§1.5 (R)** Top-level subsystem count per component stays ≤ 7. If a new concept fits
  no existing subsystem, that is a design decision to surface, not a new top-level
  directory to create silently.
- **§1.6 (M)** No `util`, `common`, `helpers`, `shared`, or `misc` packages. A helper
  belongs to the concept it serves, to `platform/`, or it graduates (§4).
- **§1.7 (R)** Tests live in the package directory (Go's compilation model; never a
  `tests/` subdirectory). New tests default to the **external test package**
  (`package foo_test`), reaching unexported seams via `export_test.go`; in-package
  white-box tests are reserved for cases that genuinely need unexported access.
  Cross-package suites get a dedicated test-only package (e.g. `internal/e2e`,
  `internal/<subsystem>/<subsystem>test`). *(Amended 2026-06-13.)*

## §2 Lifecycle ownership

- **§2.1 (M)** Every multi-step state machine (a status column plus transitions, or an
  in-memory phase sequence) has exactly **one owning package** that exposes guarded
  transition methods. Examples: a scan's lifecycle, a scanner container's run
  inside it.
- **§2.2 (M)** Only the owner writes the aggregate's state columns. Other packages read
  via the owner's API or act through it. HRG §7 guards (`WHERE status = $expected`,
  `RowsAffected` checks) still apply — they live *inside* the owner.
- **§2.3 (M)** The owner declares its states and transitions in one place: a typed enum
  (HRG §3: start at 1) plus transition methods. A reader must be able to learn the
  whole state machine from the owner package without tracing callers.
- **§2.4 (M)** Sweepers, reapers, and reconcilers for a lifecycle live with (or call
  into) the owner. A non-terminal state's guaranteed exit (HRG §7) is the owner's
  responsibility.
- **§2.5 (R)** Cross-component lifecycle seams (e.g., a scan in the server ↔ the
  scanner container that runs it) are documented on the owning type's godoc: which
  side owns the clock, which side owns the retry, what arrives late and how it
  reconciles.

## §3 Decomposition and named phases

- **§3.1 (M)** A comment that names a phase ("// Phase 3: sign CSR", "// --- bundle
  server") becomes a function with that name. Orchestration functions read as a
  sequence of named steps.
- **§3.2 (R)** Functions stay under ~80 lines. Exceeding it requires the same kind of
  justification as an HRG deviation: inherent sequential complexity (e.g., a resumable
  streaming loop) — not "it grew".
- **§3.3 (M)** A pipeline implemented twice (e.g., the same run sequence written once per
  scanner) is one pipeline with explicit variation points, not two divergent copies.
- **§3.4 (M)** Domain nouns get types with behavior. State manipulated as loose rows +
  request structs passed between packages is the failure mode this standard exists to
  prevent.

## §4 Graduation and the shared kernel

- **§4.1 (M)** Rule of three. Logic repeated in 2+ components is a graduation
  candidate. At the third use it moves to the shared kernel (Appendix A). Logic
  repeated within one component graduates to that component's `platform/` or to the
  owning concept package.
- **§4.2 (M)** No speculative generality. Nothing enters the shared kernel without
  existing call sites that it replaces. "Super powerful generic" APIs designed ahead of
  consumers are rejected at review.
- **§4.3 (M)** Shared-kernel API quality bar: small exported surface, godoc on every
  exported identifier (HRG §1), stated concurrency contract, no transitive policy
  decisions hidden in defaults.
- **§4.4 (R)** Helpers hide *headaches*, not *decisions*. If call sites would need to
  configure away the helper's behavior, the abstraction boundary is wrong — keep the
  decision at the call site.

## §5 Seams and dependency rules

- **§5.1 (M)** Dependency direction: `transport → subsystem → platform → shared kernel`.
  Never the reverse. Subsystems do not import `transport`.
- **§5.2 (M)** Cross-subsystem dependencies go through small interfaces defined at the
  **consumer** (Go convention), implemented by the providing subsystem, wired in `cmd/`.
  No subsystem imports another subsystem's internals.
- **§5.3 (M)** Event-shaped seams (e.g., "scan finished → report builds")
  are wired as callbacks/interfaces at the composition root, keeping the import graph
  acyclic.
- **§5.4 (M)** Each subsystem registers its own transport sub-router/sub-server; the
  top-level server mounts subsystems. Adding an endpoint touches one subsystem plus one
  mount line, not a global wiring file.

## §6 RPC naming symmetry

- **§6.1 (M)** Packages implementing or consuming a proto service are named after the
  **service**, identically on both sides of the wire. `outrider.v1.ResultCallback`
  ⇒ `.../resultcallback` (the server on one side, the client on the other). An
  engineer on either side finds the counterpart by name.
- **§6.2 (R)** One proto service per package; clients and servers for the same service
  may share the package when both exist in one component.

## §7 Inversion-of-control boundaries

- **§7.1 (M)** Frameworks (code that calls yours) exist only where many implementations
  meet one contract. Recognized boundary: the scanner integrations, many scanners
  behind one contract. Everywhere else: plain calls.
- **§7.2 (M)** Plugin-boundary kits are **composition kits**, not template-method bases.
  Hoist what is genuinely identical (resolver caches, polling loops, output truncation,
  naming codecs); each implementation keeps owning its semantic differences (checkpoints
  vs snapshots, clone vs revert).
- **§7.3 (M)** Long-lived daemons use the shared service runtime for init order, signal
  handling, and graceful shutdown once it exists; deviations are documented.

## §8 Verification protocol (architecture changes)

Applies to any change that moves code across packages or consolidates state logic, in
addition to the per-language gates (HRG/HRP/HRW).

- **§8.1 (M)** Per-commit gates: `go vet`, `go build` (under all build tags used by the
  component), `go test -race`, `golangci-lint run`, for every touched component. In
  Outrider the Go gate is `python make.py check server`, which runs them in the build
  container.
- **§8.2 (M)** Move-only commits are separated from behavior commits. Move-only commits
  show zero logic delta under `git diff --color-moved=dimmed-zebra`. Behavior commits
  carry tests.
- **§8.3 (M)** SQL guard manifest: before and after each migration wave, extract every
  state-transition statement and its guard (scripted). The diff may show relocations
  only — a lost or weakened guard fails the wave.
- **§8.4 (M)** Lifecycle consolidations are preceded by characterization tests pinned to
  current behavior (race-sensitive paths under `-race`), written **before** code moves.
- **§8.5 (M)** Each wave ends with an independent adversarial equivalence review of the
  full wave diff before the wave is tagged.
- **§8.6 (M)** Every completed wave is tagged so post-hoc live validation can bisect by
  wave. Tag format: `hra-wave-<n>`. Tags are repo-global. Scope one to the server
  with `git log hra-wave-<n-1>..hra-wave-<n> -- src/server/`.

---

## Appendix A, canonical package map

The map evolves by amending this appendix. Structure changes outside it violate 1.1.
Outrider's Go code is one module, `outrider`, at `src/server/`. The map below is
relative to that root.

### server (`src/server/`)

```
cmd/
  outrider/          # the server's composition root
  outrider-egress/   # the egress proxy's composition root
  outrider-runner/   # the scanner runner's composition root
internal/
  site/              # sites and their start URLs
  scan/              # scan lifecycle owner: states, queue, worker, scan API
  finding/           # normalized findings, collapse, compare, dismissals
  scanner/           # the scanner side
    job/             #   the job contract shared by the server and the runner
    runner/          #   the runner loop
    zap/ nuclei/ testssl/ feroxbuster/   # one adapter per scanner
  egress/            # scope file, address policy, refusal log, proxy
  report/            # the HTML export
  platform/          # buildinfo, db, httpguard, httpjson, httpserve, logging, safego, torcontrol
    torcontrol/      #   the Unix-socket client of Tor's control port
  transport/mcp/     # the MCP server at /mcp (package mcptransport)
  webui/ health/     # thin HTTP packages, unchanged
```

What each subsystem owns:

- `site`: the saved sites, each a name and its start URLs. The hosts of those URLs are the
  site's scope.
- `scan`: the scan and scanner-run state machines (2.1), the queue that runs one scan at a
  time, the worker that hands jobs to the scanners and stores what they return, and the
  scan API.
- `finding`: the normalized finding and its fingerprint, the collapse of one rule's hits
  into one finding, the comparison with an earlier scan, and dismissals.
- `scanner`: the scanner side. `job` is the job directory contract that the server and
  the runner both import, `runner` runs one job at a time in a scanner container, and each
  adapter starts its tool and turns the tool's output into findings.
- `egress`: the scope file, the policy that refuses non-public addresses, the log of
  refused destinations, and the forward proxy that `outrider-egress` runs, in direct
  mode or in Tor mode, where it hands every connection to Tor's SOCKS port.
- `report`: the HTML export of a scan.

Each binary under `cmd/` is a composition root (1.4): env parsing, construction, wiring
and lifecycle. `cmd/outrider` also carries the healthcheck subcommand the image runs.

`webui` and `health` hold no domain logic. They are thin HTTP packages (1.3) that
`cmd/outrider` mounts. `transport/mcp` is a transport whose tools call the JSON API in
process, so an agent gets what the dashboard's requests get. It is not as thin as 1.3
asks, and stays in transport on purpose. In front of an Attack start it runs a handshake
only MCP needs: it reads the site and its scans, checks the confirmation the agent sends
back against its HMAC key, records it as spent and then sends the start, holding a slot
that keeps the agent's own site changes out of that sequence, as the MCP server it was
copied from does. The handshake decides only whether the agent may send the API's own
`confirm_attack`, and the scan API still refuses an Attack start without it. The
dashboard asks the owner directly, so no subsystem has a use for the handshake. A
subsystem that brings its own routes registers its own sub-router (5.4), and
`cmd/outrider` mounts it beside them.

### Shared kernel

Outrider has one Go component, so it has no shared kernel. If a second Go component
arrives, the kernel is created by graduation (4.1) at the third use, and this appendix
records where it lives.
