# Outrider repo setup: design

Date: 2026-12-01. Status: draft, waiting for the owner's approval.

## Intent

Outrider is a personal project, unrelated to Foresee Security. It is a self-hosted orchestrator
that drives several web security scanners against a target as one scan and hands back one
readable report.

This first piece of work sets up the repository the product will be built in. It is a light
version of the Voltz repo's setup, so every later change lands in a repo that already has its
standards, its gate, CI, a release flow and a Claude Code workspace. The owner wants Voltz's
discipline from the first commit, and wants every merge to `main` to reach installations as an
update.

## Goals

- A Claude Code workspace adapted from Voltz: CLAUDE.md, settings, plugins, edit hooks, the
  `/goupgrade` and `/fix-dependabot-alerts` commands, and a new `/scanner-upgrade` command.
- `make.py`: Voltz's build CLI, cut down, still re-executing into a pinned build container so the
  gate is identical on the dev machine and in CI.
- CI that runs exactly `python3 make.py check all`.
- A release flow: every merge to `main` publishes versioned images to GHCR and a GitHub Release.
- A walking skeleton of the product (a Go server serving an embedded Solid page), so the gate,
  the image build, the release and an install on Beast are all proven end to end.
- Container and compose conventions written down and applied to the skeleton, at the level of
  care Voltz's containers get.
- Installs on any Docker host from `compose.yaml` plus `.env`, and on Unraid through Compose
  Manager.

## Non-goals

- Any scanner integration, scan engine, data model or report. Those are later steps.
- An Unraid plugin. Outrider is a compose app.
- Submitting to Unraid Community Applications now. The design only keeps it possible.
- The Voltz pieces with no counterpart here: proto and buf, SDK generation, the migration
  tooling, AutoQA and release candidates, the build-inputs mirror, sidecar gates, Rust, C++,
  the logs CLI, `/study`.

## Anti-goals

- A port so faithful it drags Voltz's size along. Every piece kept has to earn its place in a
  repo with three gate targets.
- A gate that behaves differently on the dev machine and in CI.
- A release that ships a set of containers nobody tested together.
- Anything that exposes an Outrider instance beyond its owner. Outrider makes requests to any
  address it is given, so a reachable instance is a request-forgery tool for whoever reaches it.

## Constraints

- `0xntpower/Outrider` stays private until the first version is released, then goes public.
- The dev machine is Windows (PowerShell and Git Bash). Host prerequisites stay what Voltz needs:
  Docker, and Python 3.11 or later to bootstrap `make.py`.
- Beast runs Unraid 7.4.1 with Docker 29.8.2. `docker compose` there comes from the Compose
  Manager plugin, not from Unraid itself.
- `/root/.docker` on Beast is a symlink to `/boot/config/plugins/dockerMan`, so a `docker login`
  survives a reboot.
- Unraid downloads container icons server-side with no credentials, so an icon URL in a private
  repo fails. Beast's `/boot/config/go` already copies
  `/boot/config/claude-context/icons/<container>-icon.png` into dockerMan's icon cache at boot for
  this case.
- Standards live in `docs/standards/`: HRA, HRG, HRP and HRW. HRW is adapted for Solid (decided).
- Beast's authority tiers apply. A new compose stack and a Tailscale Serve change are Tier 2 and
  are asked for when they happen.

## Approaches

### Packaging

1. **An Unraid plugin that runs the containers.** Rejected by the owner: Outrider has to install
   on any Docker host.
2. **A compose app.** Picked.
3. **One all-in-one container.** Rejected for the core design. It either mixes the Java, Python,
   Ruby and Go toolchains of every scanner in one image, or needs the Docker socket, which is root
   on the host.

### The Unraid Apps store, later

Community Applications accepts single-container templates only. A multi-container app gets there
one of three ways: a template per container (as Immich does), a core that starts its scanners
through the Docker socket (as Nextcloud AIO does), or an all-in-one image (as Cerberus-AIO does).
Separate scanner containers keep all three open, so the choice waits until submission.

### CI runners while the repo is private

1. **GitHub-hosted runners.** The same setup before and after going public, never competes with
   Voltz's gate on Beast, but spends the private repo's monthly minutes.
2. **A self-hosted runner on Beast.** Picked by the owner. Free, with warm caches. It must be
   removed before the repo goes public, because a pull request from a fork of a public repo would
   run its code on Beast. At that point CI moves to GitHub-hosted runners.

CI runs automatically only on pull requests from `dev` into `main`, before the merge (owner's
decision). Everything else is gated locally with `make.py check`, which is the same gate.

## Design

### Repository layout

```
make.py                     build CLI bootstrap
tools/make/                 build CLI package (gate target "buildtools")
src/server/                 Go module "outrider": cmd/ and internal/ laid out per HRA
src/web/                    Solid app: Vite, TypeScript strict, Tailwind
deploy/build/Dockerfile     the gate container
deploy/outrider/Dockerfile  the Outrider image
deploy/scanners/            one directory per scanner image, plus scanners.toml
compose.yaml                the install, at the root
.env.example
assets/                     icon: SVG master and a 512 px PNG
docs/standards/             HRA, HRG, HRP, HRW
docs/superpowers/specs/     designs
.claude/                    settings, hooks, commands
.github/                    workflows, dependabot.yml
VERSION
LICENSE                     Apache-2.0 (owner's decision)
.gitignore
.gitattributes
.dockerignore
```

`.gitignore` covers everything from the first commit (owner's request): Go build output and test
caches, `node_modules` and Vite output, Python caches and virtualenvs, the embed output apart from
its placeholder, `.env` and every other local secret file (never `.env.example`), the local data
directory, `_dist`, editor and OS files, `.claude/settings.local.json`, `.claude/worktrees/`, and
the repowise index. `.gitattributes` forces LF line endings, since the dev machine is Windows and
the gate runs on Linux.

One Go module named `outrider`, no `go.work`. Vite builds the UI into
`src/server/internal/webui/dist/`, which the server embeds with `embed`. That directory is
gitignored apart from a placeholder, so `go build` works before any frontend build.

### Branches and versions

- `dev` is the default branch. Feature branches merge into `dev`. Merging `dev` into `main` is a
  release.
- `VERSION` holds a SemVer version, starting at `0.1.0`. A pull request into `main` must raise it
  above the newest `v*` tag, checked in CI. The release job tags `v<VERSION>`.
- The repo goes public at the first version the owner calls released.

### Build CLI

Ported from Voltz's `make.py` and `tools/make/`, keeping their shape:

- `make.py` re-executes into the pinned `outrider-build:local` container on every OS, as Voltz's
  `container.py` does: the repo bind-mounted, Go and npm caches in named volumes, `node_modules`
  in a named volume, and the image rebuilt when its Dockerfile changes.
- `tools/make/tool-versions.env` is the single source of truth for Go, Node, Python, every gate
  tool and the base image digests. `make.py pins` fails when anything that consumes a pin drifts:
  the `go` and `toolchain` lines in go.mod, Dockerfile `FROM` tags, the biome package and schema.
- Commands: `check [target]`, `build`, `lint`, `test`, `pins`, `pin-images`, `images [--push]`,
  `list`, `clean`. Targets: `server`, `web`, `buildtools`, and `all`. `pin-images` moves every
  base image digest in `tool-versions.env` to its tag's current digest and rewrites every
  reference, as Voltz's does.
- Gate steps, every one blocking:
  - `server`: `go vet`, build, golangci-lint (Voltz's `.golangci.yml` adapted), `go test -race`,
    govulncheck, nilaway.
  - `web`: `tsc --noEmit`, biome (errors block), vitest, `vite build`.
  - `buildtools`: mypy strict, pyright strict, ruff check, ruff format check, pytest.
  - Across the repo, as part of `all`: `pins`, actionlint on workflows, hadolint on Dockerfiles,
    `docker compose config` on `compose.yaml`.
- Left behind from Voltz: changed-scope gating, the coverage ratchet, codegen, SDK generation,
  migrations, packaging, artifacts, the codebase digest and map, the build-inputs mirror. The repo
  is small enough to gate everything on every run.
- Versions are looked up when the setup is built, never copied from Voltz: the newest stable Go,
  the active Node LTS, a current Python for the tooling.

### Who moves a pin (my call)

Every pin has exactly one owner, so no automated pull request fights the drift check:

- Toolchain and base images (`tool-versions.env`): `/goupgrade` for Go, `make.py pin-images` for
  the base image digests, and a hand edit of the manifest for gate tools. Dependabot does not
  watch Dockerfiles.
- Scanner images (`scanners.toml`): only `/scanner-upgrade`, so a scanner never moves outside its
  contract tests.
- Go modules, npm packages and GitHub Actions: Dependabot, weekly and grouped. Biome is excluded
  from npm updates because its version lives in the manifest.

### Architecture (my call)

amd64 only for now, which covers Unraid and nearly every server. Pins are multi-arch index
digests (what `tag@sha256` resolves to anyway), so adding arm64 later only means adding a buildx
platform.

### Walking skeleton

- Go: `cmd/outrider` does composition only (HRA 1.4). The server serves the embedded UI and
  `GET /healthz`, logs JSON through slog, shuts down gracefully and reports its version from
  ldflags.
- Solid: one placeholder page on the adapted HRW stack, with light and dark themes. No features.
- No SQLite yet. It arrives with the first feature that stores something.
- Its purpose is to give every gate target, the image build, the release and the install
  something real to act on.

### Container and compose conventions

Applied to the skeleton now and to every scanner image later.

- Images: `ghcr.io/0xntpower/outrider` and `ghcr.io/0xntpower/outrider-<scanner>`. Containers:
  `outrider` and `outrider-<scanner>`. Compose project: `outrider`.
- Every container in the stack runs an image this repo builds. Upstream scanner images appear
  only as `FROM` lines pinned by digest. One release tag therefore names the whole tested set, and
  `docker compose pull` with an unchanged compose file still moves every container together.
- `compose.yaml` uses `${OUTRIDER_VERSION:-latest}` on every image. Each release pushes
  `<version>` and `latest`.
- A release that changes `compose.yaml` itself (a new scanner, variable or volume) says so at the
  top of its release notes, with the step to fetch the new file (owner's decision). Image pulls
  alone never carry such a change. Once the UI exists, Outrider also shows a banner when its stack
  is older than the newest release's compose file. Rewriting its own stack would need the Docker
  socket, which is ruled out.
- Every image carries `org.opencontainers.image.licenses=Apache-2.0`.
- Dockerfiles: multi-stage, base images pinned as `tag@sha256`, a non-root user, OCI labels
  (title, description, source, version, revision, licenses, url) with `source` pointing at the
  repo so GHCR links the package. The Go binary is static (CGO off) on a minimal runtime image.
- Every compose service: `restart: unless-stopped`, a shared `x-logging` anchor (json-file with
  size and file caps), a healthcheck, `cap_drop: [ALL]` with only what its tool needs added back,
  `security_opt: [no-new-privileges:true]`, a read-only root filesystem with tmpfs where the tool
  allows it, a memory limit with `memswap_limit` set (Beast's rule), and a `stop_grace_period`
  where shutdown matters.
- Networking: scanners sit on an internal network with no published ports. Only `outrider`
  publishes, on `${OUTRIDER_BIND:-127.0.0.1}:${OUTRIDER_PORT:-8730}`. Loopback is the default
  because of the request-forgery anti-goal. 8730 is free on Beast today.
- Unraid: every service carries a `net.unraid.docker.icon` label pointing at the repo's PNG, which
  works once the repo is public. The WebUI and shell labels depend on the host, so they go in a
  host-specific override, as in Beast's ZAP stack.
- Data: one bind-mounted directory for Outrider's state, `${OUTRIDER_DATA:-./data}`.

### CI and release

- `.github/workflows/ci.yml` runs automatically only on pull requests from `dev` into `main`
  (owner's decision), plus `workflow_dispatch` for a run by hand. It runs on the Outrider runner
  on Beast (`runs-on: [self-hosted, beast-outrider]`), builds the gate container, then runs
  `python3 make.py check all` and the VERSION check. Actions are pinned by commit SHA, with the
  least `permissions`. Containers a run starts carry the run's ID as a label and are removed at
  the end, as Voltz's CI does.
- `.github/workflows/release.yml` runs on pushes to `main` on the same runner, in this order:
  1. Refuse to publish unless `VERSION` is above the newest `v*` tag, the pull request that
     produced this push passed CI on its head commit, and this commit's tree equals that head's
     tree, so what ships is exactly what was gated. A private repo on GitHub Free has no branch
     protection, so the release job is the guard (my call).
  2. Build every image.
  3. Start the whole set from `compose.yaml` with the images just built, wait for every
     healthcheck, check `/healthz` reports the new version, and, once scanners exist, run every
     scanner's live contract test. Nothing is pushed if any of it fails (my call, from the
     "tested together" anti-goal).
  4. Push `<version>` and `latest` to GHCR with `GITHUB_TOKEN` (`packages: write`), tag
     `v<VERSION>`, and create the GitHub Release with `compose.yaml`, `.env.example` and release
     notes. The packages stay private while the repo is.
- Pull requests into `main` also run the live contract tests once scanners exist.
- The runner: a new compose stack on Beast, `github-runner-outrider` (Beast's naming), registered
  to this repo only with the label `beast-outrider`, modelled on the `github-runner-socials`
  stack: the pinned `myoung34/github-runner` image, `cgroup_parent: /ci` so it shares the CI
  memory cap with Beast's other runners, persisted registration, and a work directory on the cache
  pool. `make.py` reads `OUTRIDER_BUILD_CGROUP_PARENT` and puts the containers it starts under the
  same cgroup. It is a Tier 2 change on Beast and is asked for when it happens. It is removed, and
  CI moved to `ubuntu-latest`, before the repo goes public.
- `README.md`: a clean README written through avoid-ai-writing (owner's request): what Outrider
  is, install with compose (any host, and Unraid through Compose Manager), updating, developing
  with `make.py`, the license.
- `.github/dependabot.yml`: gomod, npm (biome excluded) and github-actions, weekly and grouped.
- A private personal repo does not get CodeQL, secret scanning or push protection. They are added
  when the repo goes public.

### Claude Code workspace

- `CLAUDE.md`, adapted from Voltz's current `dev`. Kept: the golden rule, what Outrider is, the
  layout, the build CLI, the plugins table, the note that edit hooks are best-effort, the
  maintenance commands, working in parallel with worktrees, auto-mode denials, the standards
  table (HRA, HRG, HRP, HRW) with key rules for Go, Python and Solid TypeScript, the definition of
  done, zero-tolerance analyzer rules, and what not to do. Dropped: C++, debugging deployed
  systems, the logs CLI, release candidates and AutoQA, proto, and component CLAUDE.md
  maintenance until there are components.
- `.claude/settings.json`: Voltz's plugins (repowise, avoid-ai-writing, superpowers, github, and
  the gopls, typescript and pyright language servers) and permissions. Edit hooks for goimports,
  go vet and biome. No protobuf guard.
- Commands: `/goupgrade` and `/fix-dependabot-alerts`, adapted to this repo's paths, slug and
  targets with the Voltz-only steps removed, and the new `/scanner-upgrade` below.
- Skills: Voltz's two repo skills (`voltz-api`, `voltz-pa`) only make sense for Voltz, so none are
  copied.
- Standards: HRW is adapted for Solid. The element layer becomes the Solid port of shadcn/ui,
  generated into the repo, solid-ui 1.0 on Solid 2 and UI SDK primitives styled with Tailwind v4 (ruled 2026-12-02: solid-ui dropped Kobalte at 1.0, and Solid 2 is the current major). Server state goes through
  TanStack Solid Query, local UI state uses Solid signals and stores, routing is `@solidjs/router`,
  icons are `@lucide/solid`. The rules on tokens, themes, layout, states, keyboard, motion, copy and
  gates stay as they are. HRA, HRG and HRP keep their rules and get their Voltz-specific references
  replaced (names, and HRA's Appendix A package map).
- Visual identity (owner's decision): Outrider follows HRW's look as written, including its
  palette, type and surfaces, because it already produces a good dashboard. Only what is
  Foresee's alone changes: Outrider has its own name and its own logo and icon, and no Foresee
  wordmark, name or link appears in the product or the repo. HRW's reference implementation (the
  Voltz Deployment Panel, which is React and private) stays a visual reference only, since nobody
  outside can see it. The standards' remaining Foresee mentions are removed before the repo goes
  public.

### /scanner-upgrade

Its purpose: keep every bundled scanner on its newest supported release, proven compatible, and
ship that as a release.

What it relies on:

- `deploy/scanners/scanners.toml`, one entry per scanner: its name, the upstream image, where to
  look for releases (GitHub releases or registry tags), its channel rule, and the pinned version
  and digest. The channel rule is `lts` when the project publishes an LTS line, and otherwise the
  newest stable release, never a pre-release, nightly or weekly build. The file is created now
  with no entries.
- For each scanner, added along with it: a parser unit-tested against recorded output fixtures,
  and a live contract test (`make.py scanners test <name>`) that runs the scanner image against a
  deliberately vulnerable target from a compose test profile and checks the normalized findings
  against expectations.

The steps it gives the agent:

1. Branch off the latest `dev` in a worktree.
2. For each entry, look up the newest release that fits its channel rule from the upstream
   source. Never assume a version.
3. If nothing is newer, report that and stop.
4. For each newer release, read the upstream changelog between the pinned and the new version for
   changes to CLI flags, output format and API.
5. Move the pin (version and digest), rebuild that image, and run its fixture tests and its live
   contract test. Fix any breakage at its root, re-record the fixtures from the new version, and
   explain every change to an expectation.
6. Run the full gate.
7. Raise `VERSION` (patch, or minor when users would see a change in behavior) and write release
   notes listing each scanner's old and new version.
8. Commit, open a pull request into `dev` and merge it (CI does not run on pull requests into
   `dev`, the local gate in step 6 covers it). Then open the release pull request from `dev` into
   `main`, wait for CI, merge, and watch the release workflow until the images and the GitHub
   Release exist.
9. If `dev` holds other unreleased work, stop before the release pull request and ask the owner,
   because that work would ship with it.

The command is written now. Until the first scanner lands the manifest is empty, so the command
stops at step 3.

### Running it on Beast

After the first release, with the owner's go-ahead at that time (Tier 2):

- `docker login ghcr.io` on Beast with a classic token that holds only `read:packages`, the token
  kept in `/boot/config/claude-context/secrets/`.
- A Compose Manager stack `outrider` from the release's `compose.yaml`, with an override for the
  WebUI and shell labels, autostart on, and `memswap_limit: -1` beside every memory limit.
- The icon from `/boot/config/claude-context/icons/outrider-icon.png` while the repo is private.
- Owner-only access the way ZAP has it: Tailscale Serve on its own port, in front of an nginx gate
  that admits only the owner's `Tailscale-User-Login` and refuses cross-site requests.
- A note and a runbook in `claude-context`.
- Proof that updates work: merge a VERSION bump to `main`, see Compose Manager flag the update,
  apply it, and see the new version on `/healthz`.

## Left to the builder

- Exact tool and base image versions, looked up rather than copied.
- The icon artwork: a clean placeholder that still reads at 64 px, which the owner may replace.
- Which minimal runtime image the Go binary uses.
- How the embed placeholder is arranged.
- What exactly goes in the gate container, and how the CI cache is keyed.
- README wording, run through avoid-ai-writing.
