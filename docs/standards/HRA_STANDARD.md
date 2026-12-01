# HRA — High-Reliability Architecture Standard v1.0

Component-internal architecture rules for all voltz codebases. HRA governs *where code
lives and who owns state*; HRG/HRP/HRC govern how individual code is written. Like those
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
  `internal/<subsystem>/<concept>`. Subsystems are product vocabulary (the execution
  planes: `analysis`, `fleet`, `postanalysis`, `access`, ...), never mechanisms.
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
  transition methods. Examples: the task lifecycle, the machine lifecycle, the provider
  claim pipeline, the provider-side analysis run.
- **§2.2 (M)** Only the owner writes the aggregate's state columns. Other packages read
  via the owner's API or act through it. HRG §7 guards (`WHERE status = $expected`,
  `RowsAffected` checks) still apply — they live *inside* the owner.
- **§2.3 (M)** The owner declares its states and transitions in one place: a typed enum
  (HRG §3: start at 1) plus transition methods. A reader must be able to learn the
  whole state machine from the owner package without tracing callers.
- **§2.4 (M)** Sweepers, reapers, and reconcilers for a lifecycle live with (or call
  into) the owner. A non-terminal state's guaranteed exit (HRG §7) is the owner's
  responsibility.
- **§2.5 (R)** Cross-component lifecycle seams (e.g., orchestrator task ↔ provider run)
  are documented on the owning type's godoc: which side owns the clock, which side owns
  the retry, what arrives late and how it reconciles.

## §3 Decomposition and named phases

- **§3.1 (M)** A comment that names a phase ("// Phase 3: sign CSR", "// --- bundle
  server") becomes a function with that name. Orchestration functions read as a
  sequence of named steps.
- **§3.2 (R)** Functions stay under ~80 lines. Exceeding it requires the same kind of
  justification as an HRG deviation: inherent sequential complexity (e.g., a resumable
  streaming loop) — not "it grew".
- **§3.3 (M)** A pipeline implemented twice (e.g., self-managed vs managed provider
  claim) is one pipeline with explicit variation points, not two divergent copies.
- **§3.4 (M)** Domain nouns get types with behavior. State manipulated as loose rows +
  request structs passed between packages is the failure mode this standard exists to
  prevent.

## §4 Graduation and the shared kernel

- **§4.1 (M)** Rule of three. Logic repeated in 2+ components is a graduation
  candidate; at the third use it moves to the shared kernel (`src/core/`). Logic
  repeated within one component graduates to that component's `platform/` or to the
  owning concept package.
- **§4.2 (M)** No speculative generality. Nothing enters the shared kernel without
  existing call sites that it replaces. "Super powerful generic" APIs designed ahead of
  consumers are rejected at review.
- **§4.3 (M)** Shared-kernel API quality bar: small exported surface, godoc on every
  exported identifier (HRG §1), stated concurrency contract, no transitive policy
  decisions hidden in defaults. The existing `mtls`, `grpcx`, `safego` packages are the
  reference standard.
- **§4.4 (R)** Helpers hide *headaches*, not *decisions*. If call sites would need to
  configure away the helper's behavior, the abstraction boundary is wrong — keep the
  decision at the call site.

## §5 Seams and dependency rules

- **§5.1 (M)** Dependency direction: `transport → subsystem → platform → shared kernel`.
  Never the reverse. Subsystems do not import `transport`.
- **§5.2 (M)** Cross-subsystem dependencies go through small interfaces defined at the
  **consumer** (Go convention), implemented by the providing subsystem, wired in `cmd/`.
  No subsystem imports another subsystem's internals.
- **§5.3 (M)** Event-shaped seams (e.g., "analysis completed → post-analysis starts")
  are wired as callbacks/interfaces at the composition root, keeping the import graph
  acyclic.
- **§5.4 (M)** Each subsystem registers its own transport sub-router/sub-server; the
  top-level server mounts subsystems. Adding an endpoint touches one subsystem plus one
  mount line, not a global wiring file.

## §6 RPC naming symmetry

- **§6.1 (M)** Packages implementing or consuming a proto service are named after the
  **service**, identically on both sides of the wire. `voltz.provider.v1.ProviderCallback`
  ⇒ `.../providercallback` (server in orchestrator, client in provider). An engineer on
  either side finds the counterpart by name.
- **§6.2 (R)** One proto service per package; clients and servers for the same service
  may share the package when both exist in one component.

## §7 Inversion-of-control boundaries

- **§7.1 (M)** Frameworks (code that calls yours) exist only where many implementations
  meet one contract. Recognized boundaries: hypervisor backends, paworker jobs
  (voltz-job SDK), the service runtime (`voltzsvc`). Everywhere else: plain calls.
- **§7.2 (M)** Plugin-boundary kits are **composition kits**, not template-method bases.
  Hoist what is genuinely identical (resolver caches, polling loops, output truncation,
  naming codecs); each implementation keeps owning its semantic differences (checkpoints
  vs snapshots, clone vs revert).
- **§7.3 (M)** Long-lived daemons use the shared service runtime for init order, signal
  handling, and graceful shutdown once it exists; deviations are documented.

## §8 Verification protocol (architecture changes)

Applies to any change that moves code across packages or consolidates state logic, in
addition to the per-language gates (HRG/HRP/HRC).

- **§8.1 (M)** Per-commit gates: `go vet`, `go build` (under all build tags used by the
  component), `go test -race`, `golangci-lint run`, for every touched component. In the
  monorepo, gates run per-component (`./src/<component>/...`) since build tags differ
  (e.g. provider requires `-tags libvirt` with CGO on Linux).
- **§8.2 (M)** Move-only commits are separated from behavior commits. Move-only commits
  show zero logic delta under `git diff --color-moved=dimmed-zebra`. Behavior commits
  carry tests.
- **§8.3 (M)** SQL guard manifest: before and after each migration wave, extract every
  state-transition statement and its guard (scripted; see `scripts/`). The diff may show
  relocations only — a lost or weakened guard fails the wave.
- **§8.4 (M)** Lifecycle consolidations are preceded by characterization tests pinned to
  current behavior (race-sensitive paths under `-race`), written **before** code moves.
- **§8.5 (M)** Each wave ends with an independent adversarial equivalence review of the
  full wave diff before the wave is tagged.
- **§8.6 (M)** Every completed wave is tagged so post-hoc live validation can bisect by
  wave. Tag format: `hra-wave-<n>`. In the monorepo, tags are repo-global; scope to a
  component via `git log hra-wave-<n-1>..hra-wave-<n> -- src/<component>/`.

---

## Appendix A — canonical component maps

Maps evolve by amending this appendix; structure changes outside these maps violate §1.1.
All components live in the Voltz monorepo (`Foresee-Security/Voltz`) under
`src/<component>/`; maps below are relative to each component root.

### orchestrator (`src/orchestrator/`)

```
internal/
  analysis/          # submission → verdict lifecycle
    submission/      #   create, validate, admission (quota/usage gates at entry)
    task/            #   the task state machine (owner; §2)
    scheduling/      #   dispatch loop, sweepers, completion
    report/          #   report assembly, artifacts
    usage/           #   metering, cost ledger
  fleet/             # sandbox-fleet plane
    provider/        #   provider records, capabilities, health
    enrollment/      #   claim pipeline, self-managed + managed (one pipeline; §3.3)
    machine/         #   machine lifecycle (owner), pools, provisioning
    image/           #   base images, versioning, distribution
    tunnel/          #   WireGuard peers, hub
  postanalysis/      # DAG, step types, paworker fleet + RPC
  access/            # orgs, users, authn/z, api keys, invites, totp,
                     # webhooks, notifications, audit
  platform/          # db, blobstore, pki, config, updater, backup, observability
  transport/
    httpapi/         # thin handlers; route mounts live in internal/server
                     # (sub-router per subsystem, §5.4)
      middleware/    #   HTTP middleware chain (auth, rate-limit, request-id,
                     #   recoverer, security headers) — self-contained under the
                     #   HTTP transport
    rpc/             # proto-service servers (thin), one package per service (§6):
      providercallback/  #   voltz.provider.v1.ProviderCallback server
      paworker/          #   voltz.paworker.v1.PostAnalysisAgent server
                         #   (package paworkerrpc; dir named for the service)
      paworkerclaim/     #   paworker enrollment/claim server
```

Note (amended 2026-06-13, HRA §1 transport wave): the `paworker` RPC directory
mirrors the service name per §6 while the package clause stays `paworkerrpc`
(the move wave kept package names unchanged); importers alias it explicitly.
Route registration stays in `internal/server` (`routes_*.go`) — the §5.4
sub-router-per-subsystem mount layer the HTTP transport feeds into.

### provider (`src/provider/`)

```
internal/
  analysisrun/       # the analysis lifecycle owner (§2): dispatch → run → timeout →
                     # upload → finalize → cleanup; absorbs pool, watchdog, jobstage,
                     # uploadjournal as sub-concepts; named phases replace main.go
                     # callback wiring
  backend/           # hypervisor contract + composition kit (§7.2)
  backends/          # all implementations as peers, libvirt included
  analysisingress/   # AnalysisIngress: agent-facing RPCs + the finalize pipeline
                     # (as-built it is not §1.3-thin; thinning it behind
                     # analysisrun is backlog — amended 2026-06-13)
  fleet/             # imagecache, hostnet, wg, enroll, bundleserver
  platform/          # runtimeconfig, runtimeiso, guest access, mechanisms
  transport/         # grpc (ProviderService), claim server,
                     # providercallback client (§6 mirror)
```

### logd (`src/logd/`)

Already conformant; no restructure. Reference example of §1–§3 at small scale.

### deploy (`src/deploy/`) *(added 2026-06-13)*

```
cmd/                 # composition roots (§1.4): the three installer binaries —
                     # orchestrator-installer, provider-installer, paworker-installer
internal/
  install/           # the install domain
    installer/       #   orchestrator-stack rendering: compose/env files, TLS material
    state/           #   detect → reconcile → upgrade-in-place (manifest, plan, recovery)
    artifacts/       #   delivery bundles: download, verify, extract (offline + registry)
    preflight/       #   host readiness checks (KVM, disk, RAM, ports, kernel, clock)
    validate/        #   post-install smoke validation (health endpoints, port probes)
    setup/           #   host provisioning step: distro detect + prereqs behind a confirm
    config/          #   installer config schema (TOML) + boundary validation
  wizard/            # operator-facing collection layer: the interactive install wizards
    tui/             #   terminal capabilities, panels, progress, transcript tee
  platform/          # mechanisms (§1.2): docker, systemd, system (distro/firewall/
                     # sysctl), crypto (CA/KEK bootstrap), fsx (atomic writes, install
                     # lock), acme
packer/              # image-bake script tree (analysis base images); not Go, not §1 scope
```

### paworker (`src/paworker/`) *(added 2026-06-13)*

```
src/
  cmd/paworker/        # composition root (§1.4): enroll / run / re-enroll subcommands
  cmd/voltz-pa/        # composition root (§1.4): the standalone job-DAG runner, an
                       # internal development tool never packaged into an installer
  internal/
    worker/            # the post-analysis execution engine
      agent/           #   orchestrator bidi stream (voltz.paworker.v1.PostAnalysisAgent),
                       #   dispatch, verdict + terminal-result replay across reconnects
      discovery/       #   jobs.d --describe self-describe discovery → step registry
    enrollment/        # claim pipeline + mTLS cert lifecycle (CSR, claim, leaf renewal)
    standalone/        # substitutions that run the post-analysis DAG on one machine:
                       # no orchestrator, no Postgres, no object storage
      taskdir/         #   one saved analysis from a directory, a result zip plus an
                       #   optional sample, with the digests the job SDK verifies
      dagfile/         #   local TOML mirror of the orchestrator's pa_jobs table,
                       #   authoritative over what a job binary advertises
      store/           #   the four presigned artifact URLs from an in-process HTTP
                       #   server on a routable address (SDKs refuse a loopback host)
      run/             #   builds each JobInput, walks the graph with the shared
                       #   evaluator in core/padag, writes the run out as files
      dagview/         #   the same graph as a diagram and as JSON, ranked in run
                       #   order, so the shape is readable before a run spends the time
    platform/          # mechanisms (§1.2), all of them shared by worker/ + standalone/
      config/          #   worker TOML config + boundary validation
      pool/            #   worker-pool + lanes: two-level semaphore (global cap × per-step)
      runner/          #   job subprocess execution + length-delimited protobuf framing
# Top-level deliverables (NOT internal/ — the polyglot job-authoring surface):
sdk/{go,python,rust}/  # the voltz-job SDK jobs are written against (one per language)
jobs/                  # bundled post-analysis jobs: aggregator, ml, llm (+ canary-rs)
examples/templates/    # job-author starters: {go,python,rust} hello-world step types
```

Note: a 6-package / ~3.5k-LOC daemon sits comfortably under the §1.5 ≤7-subsystem
ceiling either flat or grouped; the `worker/` grouping is taken for platform consistency
with voltz-provider/orchestrator and to make the execution-engine boundary explicit.
Dependency direction (§5.1) holds: `worker` and `standalone` reach downward only, into
`platform/{config, pool, runner}`, and `enrollment` and every `platform/` package import
no subsystem.

Note (added 2026-08-13, amended 2026-08-14): `standalone/` is the fourth subsystem, still
inside the seven-subsystem ceiling. It is product vocabulary (running the DAG with nothing
behind it) rather than a mechanism, so `platform/` was the wrong home for it.

`pool` and `runner` went the other way. They sat under `worker/` while `standalone/run`
imported them directly, which §5.2 forbids between siblings, and §4.1 rather than §5.2 is
what settles it: two subsystems of one component use them, which graduates them to that
component's `platform/`. Neither holds a post-analysis decision, since the DAG, the verdict
and the task state all sit above them, and `pool` is generic over its payload precisely so
it cannot know what runs a job. Consumer-defined interfaces were the other candidate and
were rejected: neither package can be named in one without its own types following (the
runner's terminal-status enum, the pool's generic `Job` and `Outcome`), so the seam would
have put a second copy of that vocabulary in the consumer and a translating adapter in
`cmd/`. §7.1 arrives in the same place from the other side. A contract with a single
implementation is a plain call.

### Shared kernel (`src/core/` in monorepo; formerly voltz-networking / voltz-core)

Grows only by §4 graduation. `mtls`, `grpcx`, `safego`, `voltzlog`, `claimcode`,
`tunnel` are the seed. First planned addition: `voltzsvc` service runtime (§7.3),
harvested from the three existing daemons. In the monorepo layout, the shared kernel
lives at `src/core/` (Go module `github.com/Foresee-Security/Voltz/src/core`).
