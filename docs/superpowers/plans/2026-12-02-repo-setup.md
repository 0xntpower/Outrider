# Outrider Repo Setup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the Outrider repository with Voltz-grade tooling (build CLI in a pinned container, CI on a Beast runner, a release flow to GHCR, a Claude Code workspace) and prove it end to end with a placeholder Go and Solid app installed on Beast.

**Architecture:** `make.py` re-executes into the pinned `outrider-build:local` container and gates four targets (`repo`, `server`, `web`, `buildtools`). CI runs that same gate on pull requests from `dev` into `main` on a runner on Beast. A merge into `main` builds every image, smoke-tests the whole set from `compose.yaml`, then publishes `<version>` and `latest` to GHCR and a GitHub Release.

**Tech Stack:** Python 3 (build CLI, stdlib only), Go (stdlib only for the skeleton), Solid + Vite + TypeScript strict + Tailwind + solid-ui (the Solid port of shadcn/ui) on Solid 2, Docker Compose, GitHub Actions on a self-hosted runner.

**Spec:** `docs/superpowers/specs/2026-12-01-repo-setup-design.md`. Read it before any task.

**Voltz sources to port from:** the Voltz repo at `C:\Users\itag7\ForeseeRepos\Voltz`, branch `origin/dev` (the working tree is an old branch). Read a file with
`MSYS_NO_PATHCONV=1 git -C C:/Users/itag7/ForeseeRepos/Voltz show origin/dev:<path>`.

## Global Constraints

- Repo `0xntpower/Outrider`, private until the first real release. Branch `dev` is the default, `main` is releases. Merging `dev` into `main` is a release.
- `VERSION` is SemVer, starting `0.1.0`. Tags are `v<VERSION>`.
- Images `ghcr.io/0xntpower/outrider` (later `ghcr.io/0xntpower/outrider-<scanner>`). Containers `outrider`, `outrider-<scanner>`. Compose project `outrider`. Image tags `<version>` and `latest`. `compose.yaml` uses `${OUTRIDER_VERSION:-latest}`.
- Only `outrider` publishes a port: `${OUTRIDER_BIND:-127.0.0.1}:${OUTRIDER_PORT:-8730}`. State dir `${OUTRIDER_DATA:-./data}`.
- License Apache-2.0. Every image has OCI labels title, description, source, version, revision, licenses (`Apache-2.0`), url.
- amd64 only. Base images pinned `tag@sha256` (index digests).
- Host prerequisites: Docker, and Python 3.11+ for the bootstrap only. Every gate tool runs inside `outrider-build:local`. Every version lives in `tools/make/tool-versions.env` and is looked up when this plan runs, never copied from Voltz.
- Standards: `docs/standards/` HRA, HRG, HRP, HRW (HRW adapted for Solid in Task 2). `go test` always with `-race`.
- CI runs automatically only on pull requests from `dev` into `main`, plus `workflow_dispatch`. `runs-on: [self-hosted, beast-outrider]`. Actions pinned by commit SHA.
- Dependabot: gomod, npm (biome excluded), github-actions. Never Dockerfiles. Scanners move only through `/scanner-upgrade`.
- The humanize hook rejects any Write or Edit whose new text has a semicolon, a section sign or an em dash. Go and Python can avoid semicolons. TypeScript uses biome's `"semicolons": "asNeeded"`. CSS, nginx and anything else that needs semicolons is written with a scratch Python script carrying `@SC@` for each semicolon, decoded with `chr(59)` and run with `python -I` (see memory `reference_writing_code_past_humanize_hook`). Never reword code to dodge the hook.
- Beast work follows Beast's own CLAUDE.md. Tasks 14 and 16 are Tier 2: ask the owner before starting each one.
- Commits carry no credit trailers.

## Review Focus

1. **Release smoke test beside a live install on Beast.** `compose.yaml` fixes `container_name: outrider` and port 8730, and Beast runs the real install. The smoke run must use its own project name, container names and no published ports, and must never stop or replace the live stack. Pinned by `test_smoke_override_renames_every_service_and_drops_ports` (Task 9).
2. **Deep links and missing assets in the UI.** A browser refresh on `/settings` must get `index.html`. A request for `/assets/missing.js` must get 404, never `index.html` (which would break the page with a confusing MIME error). Pinned by `TestHandlerSPAFallback` and `TestHandlerMissingAssetIs404` (Task 7).
3. **Running `make.py` on the Windows dev machine.** From PowerShell and Git Bash, paths with drive letters must mount, and CRLF must never reach a script the container runs. Pinned by `test_docker_run_args_mounts_windows_repo_path` (Task 4) and the `.gitattributes` check (Task 1).
4. **Version and tag edge cases.** A non-SemVer or pre-release tag (`v0.1.0-rc1`, `latest`) must not break the newest-tag check, a re-run of the release for an already published version must refuse instead of re-tagging, and a version not above the newest tag must refuse. Pinned by the `release` tests (Task 10).
5. **A fresh install with no `.env`.** `docker compose up` in a directory holding only `compose.yaml` must work on defaults. Pinned by the repo gate's `compose config` step, which runs with an empty env file (Task 9).

---

### Task 1: Repository hygiene, license and first commit

**Files:**
- Create: `.gitignore`, `.gitattributes`, `.dockerignore`, `LICENSE`, `VERSION`, `CHANGELOG.md`
- Commit together with the existing `docs/standards/*`, the spec and this plan

**Interfaces:**
- Produces: `VERSION` holding `0.1.0`. `CHANGELOG.md` with `# Changelog` then one `## <version>` section per release, newest first. Task 10 parses this format.

- [ ] **Step 1: Write `.gitignore`.** Cover: Go (`*.exe`, `*.test`, `*.out`, `coverage*`, `/src/server/bin/`), the embed output `src/server/internal/webui/dist/*` with `!src/server/internal/webui/dist/.gitkeep`, Node (`node_modules/`, `src/web/dist/`, `*.tsbuildinfo`, `.vite/`, npm logs), Python (`__pycache__/`, `*.py[cod]`, `.mypy_cache/`, `.ruff_cache/`, `.pytest_cache/`, `.hypothesis/`, `.venv/`, `venv/`), secrets (`.env`, `.env.*` with `!.env.example`, `*.pem`, `*.key`, `*.token`), state (`/data/`, `_dist/`, `_build/`), Claude (`.claude/settings.local.json`, `.claude/worktrees/`, `.worktrees/`), repowise (`.repowise/`), editors and OS (`.idea/`, `.vscode/` except a shared `extensions.json`, `*.swp`, `.DS_Store`, `Thumbs.db`, `desktop.ini`).
- [ ] **Step 2: Write `.gitattributes`:** `* text=auto eol=lf`, binaries marked (`*.png binary`, `*.ico binary`, `*.woff2 binary`).
- [ ] **Step 3: Write `.dockerignore`** excluding `.git`, `node_modules`, caches, `_dist`, `data`, `.env`, `.claude`, `docs`.
- [ ] **Step 4: Write `LICENSE`** with the full Apache License 2.0 text (fetch the canonical text from `https://www.apache.org/licenses/LICENSE-2.0.txt`), `VERSION` holding `0.1.0` and a newline, and `CHANGELOG.md`:

```markdown
# Changelog

## 0.1.0

First build: the repository, its gate, CI and release pipeline, and a placeholder page.
```

- [ ] **Step 5: Verify ignores and line endings.**

Run: `git check-ignore -v .env node_modules/x src/server/internal/webui/dist/index.html data/x .claude/settings.local.json` then `git check-ignore .env.example src/server/internal/webui/dist/.gitkeep`
Expected: the first lists every path, the second prints nothing and exits 1.
Run: `git add -A && git ls-files --eol | grep -v "i/lf\|i/-text"`
Expected: no output.

- [ ] **Step 6: Commit and push both branches.**

```bash
git commit -m "Add repo hygiene files, Apache-2.0 license, standards and the setup design"
git push -u origin dev
git push origin dev:main
gh repo edit 0xntpower/Outrider --default-branch dev
```

Expected: `gh repo view 0xntpower/Outrider --json defaultBranchRef --jq .defaultBranchRef.name` prints `dev`.

---

### Task 2: Adapt the standards

**Files:**
- Modify: `docs/standards/HRW_STANDARD.md`, `docs/standards/HRA_STANDARD.md`, `docs/standards/HRG_STANDARD.md`, `docs/standards/HRP_STANDARD.md`

- [ ] **Step 1: HRW for Solid.** Rewrite section 2 so the stack is Solid with TypeScript strict, Vite and Tailwind. The element layer is the Solid port of shadcn/ui generated into `src/web/src/components/primitives/` (solid-ui by stefan-karger, on Kobalte, falling back to shadcn-solid if its CLI does not work), owned as source. Server state is TanStack Solid Query, local UI state is Solid signals and stores, routing is `@solidjs/router`, icons are `lucide-solid`, fonts self-hosted. Restate every React rule in sections 6, 7, 11 and 13 for Solid (no destructured props, `createMemo` and `createEffect` dependency rules, `<For>` and `<Index>` keyed lists, no state mixing between Query and signals). If the current Tailwind is v4, restate the config rules for its CSS-first `@theme` setup and keep every token rule. Keep palette, type, radius, themes, layout, states, keyboard, motion and copy rules unchanged (owner's decision).
- [ ] **Step 2: Identity.** In HRW, the product name becomes Outrider and the logo and icon are Outrider's own. Remove the Foresee family-link wording and every Foresee name. Appendix A keeps the Voltz Deployment Panel only as a private visual reference.
- [ ] **Step 3: HRA, HRG, HRP.** Replace Voltz and Foresee references (repo names, `voltz codebases`, component names) with Outrider's. Replace HRA's Appendix A package map with Outrider's: `src/server/cmd/outrider` (composition), `internal/<subsystem>/` per subsystem, `internal/platform/` (buildinfo now, db and config later), `internal/webui`, `internal/health`. Rules stay unchanged.
- [ ] **Step 4: Verify.**

Run: `grep -n -i -E "foresee|voltz|react|shadcn/ui|radix|react-router|tanstack query" docs/standards/*.md`
Expected: only lines that deliberately mention the private reference or name the Solid ports.

- [ ] **Step 5: Commit** `Adapt the standards for Outrider and Solid`.

---

### Task 3: Build container and tool pins

**Files:**
- Create: `tools/make/tool-versions.env`, `deploy/build/Dockerfile`

**Interfaces:**
- Produces: manifest keys `GO_VERSION`, `GO_IMAGE`, `NODE_VERSION`, `NODE_IMAGE`, `PYTHON_IMAGE`, `DISTROLESS_IMAGE`, `DOCKER_CLI_IMAGE`, `NGINX_IMAGE`, `GOLANGCI_LINT_VERSION`, `GOVULNCHECK_VERSION`, `NILAWAY_VERSION`, `ACTIONLINT_VERSION`, `HADOLINT_VERSION`, `HADOLINT_SHA256`, `MYPY_VERSION`, `PYRIGHT_VERSION`, `RUFF_VERSION`, `PYTEST_VERSION`, `HYPOTHESIS_VERSION`, `BIOME_VERSION`. Every `*_IMAGE` value is `repo:tag@sha256:<digest>`. Same file rules as Voltz's: `KEY=VALUE`, no quotes, comments on their own lines.
- Produces: image `outrider-build:local` with `go`, `node`, `npm`, `python3`, every tool above on `PATH`, `docker` with the `buildx` and `compose` plugins, `git` (with `safe.directory /workspace`), and `ENV OUTRIDER_IN_CONTAINER=1`.

- [ ] **Step 1: Look up every version.** Go: newest stable from `https://go.dev/dl/?mode=json`. Node: the active LTS from `https://nodejs.org/dist/index.json`. Each tool: its latest GitHub release. Digests: `docker buildx imagetools inspect <repo:tag>`. Use `golang:<GO_VERSION>-bookworm`, `node:<NODE_VERSION>-bookworm-slim`, a current `python:3.x-slim-bookworm`, `gcr.io/distroless/static-debian12:nonroot`, `docker:<current>-cli`, `nginx:stable-alpine`.
- [ ] **Step 2: Write the manifest**, with a header naming its consumers (this Dockerfile, `deploy/outrider/Dockerfile`, `src/server/go.mod`, `src/web/package.json` and `biome.json`, `tools/make/toolversions.py`).
- [ ] **Step 3: Write the Dockerfile**, modelled on Voltz's `deploy/build/Dockerfile` without the inputs mirror, apt snapshots, protoc, Rust, squawk, ONNX and syft: `FROM` the Go image, copy Node and Python from their images' `/usr/local`, `go install` golangci-lint, govulncheck, nilaway and actionlint at the pinned versions, download hadolint and check `HADOLINT_SHA256`, `npm install -g pyright@<v>`, `pip install` mypy, ruff, pytest, hypothesis, copy `docker` and its `cli-plugins` from the Docker CLI image. Every `FROM` reads its pin from a build arg that the manifest feeds, so the Dockerfile text holds the same `tag@sha256` as the manifest.
- [ ] **Step 4: Build and check the tools.**

Run: `docker build -f deploy/build/Dockerfile -t outrider-build:local .` then `docker run --rm outrider-build:local sh -c "go version && node --version && python3 --version && golangci-lint --version && govulncheck -version && actionlint --version && hadolint --version && mypy --version && pyright --version && ruff --version && pytest --version && docker compose version && docker buildx version"`
Expected: every version equals the manifest.

- [ ] **Step 5: Commit** `Add the pinned build container`.

---

### Task 4: make.py core and the container re-exec

**Files:**
- Create: `make.py`, `tools/__init__.py`, `tools/make/__init__.py`, `tools/make/cli.py`, `tools/make/output.py`, `tools/make/runner.py`, `tools/make/results.py`, `tools/make/targets.py`, `tools/make/container.py`
- Test: `tools/make/tests/test_targets.py`, `tools/make/tests/test_container.py`

**Interfaces:**
- Consumes: Task 3's image name and manifest path.
- Produces:
  - `targets.TargetKind = Literal["repo", "go", "web", "python"]`, `@dataclass(frozen=True) class Target(name: str, kind: TargetKind, path: str)`, `TARGETS: tuple[Target, ...]` in order `repo` (`.`), `server` (go, `src/server`), `web` (web, `src/web`), `buildtools` (python, `tools/make`), and `resolve(name: str) -> tuple[Target, ...] | None` where `"all"` returns every target.
  - `container.BUILD_IMAGE = "outrider-build:local"`, `IN_CONTAINER_VAR = "OUTRIDER_IN_CONTAINER"`, `CGROUP_PARENT_VAR = "OUTRIDER_BUILD_CGROUP_PARENT"`, `CI_RUN_VAR = "OUTRIDER_CI_RUN"`, `CI_RUN_LABEL = "outrider-ci-run"`, `CACHE_VOLUMES` (Go module cache, Go build cache, npm cache, `src/web/node_modules`), `should_use_container() -> bool`, `ensure_build_image(repo_root: Path) -> bool` (rebuild when a hash of the Dockerfile plus manifest differs from the image label `outrider.build-inputs`), `docker_run_args(repo_root: Path, argv: Sequence[str], env: Mapping[str, str]) -> list[str]` (pure), `exec_in_container(repo_root: Path) -> int`.
  - `runner.run(cmd: Sequence[str], *, cwd: Path, timeout_s: float, env: Mapping[str, str] | None = None) -> RunResult`.
  - `cli.COMMAND_NAMES`, `cli.print_help()`, `cli.suggest_command(name: str) -> NoReturn`, `cli.main(repo_root: Path) -> int`. Commands registered: `list`, `clean` now, the rest by later tasks.

- [ ] **Step 1: Write the failing tests.**

```python
def test_resolve_all_returns_every_target_in_order():
    assert [t.name for t in targets.resolve("all")] == ["repo", "server", "web", "buildtools"]

def test_resolve_unknown_is_none():
    assert targets.resolve("frontend") is None

def test_docker_run_args_mounts_windows_repo_path():
    args = container.docker_run_args(PureWindowsPath("C:/Users/x/Outrider"), ["check", "all"], {})
    assert "C:/Users/x/Outrider:/workspace" in " ".join(args).replace("\\", "/")
    assert args[-3:] == ["make.py", "check", "all"]

def test_docker_run_args_carries_cgroup_parent_and_ci_label():
    env = {"OUTRIDER_BUILD_CGROUP_PARENT": "/ci", "OUTRIDER_CI_RUN": "42-1"}
    args = container.docker_run_args(Path("/w"), ["list"], env)
    assert "--cgroup-parent=/ci" in args
    assert "--label=outrider-ci-run=42-1" in args

def test_should_use_container_false_inside(monkeypatch):
    monkeypatch.setenv("OUTRIDER_IN_CONTAINER", "1")
    assert container.should_use_container() is False
```

- [ ] **Step 2: Run them.** `python -m pytest tools/make/tests -q` on the host. Expected: import errors (modules missing).
- [ ] **Step 3: Implement** the modules by porting Voltz's `make.py`, `cli.py`, `output.py`, `runner.py`, `results.py` and the parts of `container.py` named above. Keep the git-common-dir mount, so a linked worktree works. Drop the build inputs, AutoQA, R2, Rust and wasm pieces. `docker_run_args` mounts the Docker socket, sets `-w /workspace`, passes through `CI` and the CI-run label, and uses `--user` only on Linux hosts.
- [ ] **Step 4: Run the tests** with `python -m pytest tools/make/tests -q`. Expected: PASS.
- [ ] **Step 5: Run through the container from Windows.** In PowerShell: `python make.py list`. In Git Bash: `python make.py list`. Expected: both build the image on first use, then print the four targets.
- [ ] **Step 6: Commit** `Add make.py with the container re-exec`.

---

### Task 5: Gate engine, pins and the buildtools target

**Files:**
- Create: `tools/make/gate/__init__.py`, `tools/make/gate/engine.py`, `tools/make/gate/python.py`, `tools/make/gate/repo.py`, `tools/make/toolversions.py`, `tools/make/commands/__init__.py`, `tools/make/commands/gate.py`, `tools/make/mypy.ini`, `tools/make/pyrightconfig.json`, `tools/make/ruff.toml`
- Test: `tools/make/tests/test_toolversions.py`, `tools/make/tests/test_engine.py`

**Interfaces:**
- Consumes: `targets.Target`, `runner.run`, `results.TaskResult`.
- Produces:
  - `Step = tuple[str, Callable[[], TaskResult]]`. `engine.run_target(target: Target, steps: Sequence[Step]) -> bool` runs every step in order, prints each result, and returns `False` if any failed (it does not stop at the first failure, so one run shows every problem).
  - `gate.steps_for(root: Path, target: Target) -> list[Step]`, dispatching on `target.kind`. Tasks 7 and 8 add the `go` and `web` step lists, Task 9 adds to `repo`.
  - `toolversions.load_tool_versions(root: Path) -> dict[str, str]`, `toolversions.check_versions(root: Path) -> list[str]` returning one human sentence per drift. Checks: go.mod `go` and `toolchain` lines against `GO_VERSION`, every Dockerfile `FROM` and every `ARG <KEY>_IMAGE=` default against the manifest value, `@biomejs/biome` in `src/web/package.json` and the version inside `biome.json`'s `$schema` against `BIOME_VERSION`. A consumer that does not exist yet is skipped.
  - Commands: `check [target]` (default `all`), `lint [target]`, `test [target]`, `build [target]`, `pins`. `check` prints `ALL CHECKS PASSED` only when every target passed.
  - `repo` target steps now: `pins`.
  - `buildtools` steps: `mypy --strict`, `pyright` (strict), `ruff check`, `ruff format --check`, `pytest tools/make/tests`, each scoped to `make.py` and `tools/make`.

- [ ] **Step 1: Write the failing tests.**

```python
def test_check_versions_flags_go_mod_drift(tmp_path):
    write(tmp_path / "tools/make/tool-versions.env", "GO_VERSION=1.99.1\n")
    write(tmp_path / "src/server/go.mod", "module outrider\n\ngo 1.98.0\n\ntoolchain go1.98.0\n")
    problems = toolversions.check_versions(tmp_path)
    assert any("go.mod" in p and "1.99.1" in p for p in problems)

def test_check_versions_flags_dockerfile_from_drift(tmp_path):
    write(tmp_path / "tools/make/tool-versions.env", "NGINX_IMAGE=nginx:stable-alpine@sha256:aaa\n")
    write(tmp_path / "deploy/x/Dockerfile", "FROM nginx:stable-alpine@sha256:bbb\n")
    assert toolversions.check_versions(tmp_path)

def test_check_versions_clean_tree_has_no_problems(tmp_path):
    write(tmp_path / "tools/make/tool-versions.env", "GO_VERSION=1.99.1\n")
    write(tmp_path / "src/server/go.mod", "module outrider\n\ngo 1.99.1\n\ntoolchain go1.99.1\n")
    assert toolversions.check_versions(tmp_path) == []

def test_run_target_runs_every_step_after_a_failure():
    ran = []
    steps = [("a", fail_and_record(ran, "a")), ("b", pass_and_record(ran, "b"))]
    assert engine.run_target(SOME_TARGET, steps) is False
    assert ran == ["a", "b"]
```

`write`, `fail_and_record`, `pass_and_record` and `SOME_TARGET` are small helpers in the test file.

- [ ] **Step 2: Run them** with `python make.py test buildtools` once the command exists, or `python -m pytest tools/make/tests -q` before. Expected: FAIL.
- [ ] **Step 3: Implement**, porting the relevant parts of Voltz's `gate/engine.py`, `gate/python.py`, `toolversions.py` and `commands/gate.py`, and Voltz's `mypy.ini`, `pyrightconfig.json` and `ruff.toml` (adjusted paths). Sequential targets, no parallel lanes (ponytail: add lanes when the gate gets slow).
- [ ] **Step 4: Run the gate.** `python make.py check buildtools` then `python make.py check repo`. Expected: both pass. Fix every finding in the code, never in the config.
- [ ] **Step 5: Commit** `Add the gate engine, the pins check and the buildtools target`.

---

### Task 6: pin-images

**Files:**
- Create: `tools/make/imagedigests.py`
- Modify: `tools/make/commands/gate.py` (register `pin-images`)
- Test: `tools/make/tests/test_imagedigests.py`

**Interfaces:**
- Produces: `imagedigests.image_keys(manifest: Mapping[str, str]) -> list[str]` (every key ending `_IMAGE`), `imagedigests.pin_images(root: Path, keys: Sequence[str] | None, resolve: Callable[[str], str]) -> list[str]` which, for each key, resolves `repo:tag` to its current index digest, rewrites the manifest value and every occurrence of the old `repo:tag@sha256:...` anywhere in the repo's Dockerfiles, and returns the keys that changed. The command uses `docker buildx imagetools inspect --format "{{json .Manifest}}"` as `resolve`. `make.py pin-images [KEY ...]`.

- [ ] **Step 1: Write the failing tests.**

```python
def test_pin_images_rewrites_manifest_and_dockerfiles(tmp_path):
    write(tmp_path / "tools/make/tool-versions.env", "NGINX_IMAGE=nginx:stable-alpine@sha256:old\n")
    write(tmp_path / "deploy/gate/Dockerfile", "FROM nginx:stable-alpine@sha256:old\n")
    changed = imagedigests.pin_images(tmp_path, None, lambda ref: "sha256:new")
    assert changed == ["NGINX_IMAGE"]
    assert "sha256:new" in read(tmp_path / "deploy/gate/Dockerfile")
    assert "NGINX_IMAGE=nginx:stable-alpine@sha256:new" in read(tmp_path / "tools/make/tool-versions.env")

def test_pin_images_unchanged_digest_reports_nothing(tmp_path):
    write(tmp_path / "tools/make/tool-versions.env", "NGINX_IMAGE=nginx:stable-alpine@sha256:same\n")
    assert imagedigests.pin_images(tmp_path, None, lambda ref: "sha256:same") == []
```

- [ ] **Step 2: Run** `python make.py test buildtools`. Expected: FAIL.
- [ ] **Step 3: Implement** `pin_images` and the command.
- [ ] **Step 4: Run** `python make.py check buildtools` then `python make.py pin-images` and `python make.py pins`. Expected: tests pass, the live run reports what moved (maybe nothing), pins stays clean.
- [ ] **Step 5: Commit** `Add make.py pin-images`.

---

### Task 7: Go server skeleton and the server target

**Files:**
- Create: `src/server/go.mod`, `src/server/cmd/outrider/main.go`, `src/server/cmd/outrider/healthcheck.go`, `src/server/internal/platform/buildinfo/buildinfo.go`, `src/server/internal/health/health.go`, `src/server/internal/webui/webui.go`, `src/server/internal/webui/dist/.gitkeep`, `.golangci.yml`, `tools/make/gate/golang.py`
- Test: `src/server/internal/health/health_test.go`, `src/server/internal/webui/webui_test.go`, `src/server/cmd/outrider/healthcheck_test.go`

**Interfaces:**
- Produces:
  - Module `outrider`, `go` and `toolchain` equal to `GO_VERSION`. Stdlib only.
  - `buildinfo.Version`, `buildinfo.Commit`, `buildinfo.BuildTime` (`string`, default `"dev"`, `""`, `""`), set by `-ldflags "-X outrider/internal/platform/buildinfo.Version=..."`.
  - `health.Handler(version string) http.Handler`: `GET` and `HEAD` answer 200 with `Content-Type: application/json` and body `{"status":"ok","version":"<version>"}`. Other methods answer 405 with an `Allow: GET, HEAD` header.
  - `webui.Handler() http.Handler` serving the embedded `dist` (`//go:embed all:dist`). A path with a file extension is served as a file or 404. A path without one gets `index.html`. `index.html` gets `Cache-Control: no-cache`, files under `/assets/` get `Cache-Control: public, max-age=31536000, immutable`. When `dist` holds no `index.html` (a build without the UI), every page request gets 503 with the text `The UI was not built into this binary.`
  - `cmd/outrider`: no arguments runs the server. Reads `OUTRIDER_LISTEN` (default `:8730`) and `OUTRIDER_LOG_LEVEL` (`debug`, `info`, `warn`, `error`, default `info`, anything else is a startup error). Routes `/healthz` to `health.Handler(buildinfo.Version)` and everything else to `webui.Handler()`. `http.Server` with `ReadHeaderTimeout` 10s, `ReadTimeout` 30s, `WriteTimeout` 30s, `IdleTimeout` 120s. JSON slog to stderr. On SIGINT or SIGTERM, `Shutdown` with a 15s deadline. Logs the version, commit and listen address at start.
  - `outrider healthcheck`: `runHealthcheck(ctx context.Context, url string, out io.Writer) int` GETs `http://127.0.0.1:<port of OUTRIDER_LISTEN>/healthz` with a 3s deadline, writes the body to `out`, returns 0 on 200 and 1 otherwise. Used by the compose healthcheck and the smoke test, since the runtime image has no shell or curl.
  - `server` target steps: `go vet ./...`, `go build ./...`, `golangci-lint run ./...`, `go test -race ./...`, `govulncheck ./...`, `nilaway ./...`, all with `cwd=src/server`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestHealthReturnsVersion(t *testing.T) {
	rec := httptest.NewRecorder()
	health.Handler("1.2.3").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != `{"status":"ok","version":"1.2.3"}`+"\n" {
		t.Fatalf("body = %q", got)
	}
}

func TestHealthRejectsPost(t *testing.T) {
	// POST gets 405 with Allow: GET, HEAD
}

func TestHandlerSPAFallback(t *testing.T) {
	// with a test fs holding index.html and assets/app.js: GET /settings returns index.html, no-cache
}

func TestHandlerMissingAssetIs404(t *testing.T) {
	// GET /assets/missing.js returns 404, never index.html
}

func TestHandlerWithoutUIIs503(t *testing.T) {
	// with an fs holding only .gitkeep: GET / returns 503 and the exact message
}

func TestRunHealthcheck(t *testing.T) {
	// httptest server answering 200 gives exit 0 and the body on out, a 500 gives exit 1, a closed port gives exit 1
}
```

The webui tests need the handler to take an `fs.FS`. Add `webui.HandlerFS(fsys fs.FS) http.Handler`, with `Handler()` calling it on the embedded `dist` subtree.

- [ ] **Step 2: Run** `python make.py test server`. Expected: FAIL (packages missing).
- [ ] **Step 3: Implement** the packages and `main.go` (composition only, HRA 1.4), and port Voltz's `.golangci.yml` with Voltz-only paths and rules removed. Every goroutine panic-guarded with an owner and a stop condition, `context.Context` first, `slog.InfoContext` everywhere, every exported identifier documented (HRG).
- [ ] **Step 4: Run** `python make.py check server`. Expected: every step passes, `-race` included.
- [ ] **Step 5: Commit** `Add the Go server skeleton and the server gate`.

---

### Task 8: Icon, web skeleton and the web target

**Files:**
- Create: `assets/outrider.svg`, `assets/outrider-512.png`, `src/web/` (Vite, Solid, Tailwind, primitives, `biome.json`, `vitest` config, `index.html`, `src/main.tsx`, `src/App.tsx`, `src/theme.ts`, `src/api/health.ts`, `src/styles.css`), `tools/make/gate/web.py`
- Test: `src/web/src/App.test.tsx`, `src/web/src/theme.test.ts`

**Interfaces:**
- Consumes: `/healthz` from Task 7.
- Produces:
  - Vite `build.outDir` is `../server/internal/webui/dist` with `emptyOutDir: true`, keeping `.gitkeep` (recreate it in a Vite plugin `closeBundle` hook, or copy it from `src/web/public/.gitkeep`).
  - `theme.ts`: `type Theme = "light" | "dark" | "system"`, `applyTheme(theme: Theme): void` (sets or removes `.dark` on `document.documentElement`), `readTheme(): Theme` (from `localStorage` key `outrider.theme`, default `"system"`, wrapped in try/catch), `setTheme(theme: Theme): void` (stores it, wrapped in try/catch, then calls `applyTheme`). Names follow HRW 11.4.
  - `api/health.ts`: `fetchHealth(): Promise<{ status: string, version: string }>`, used through TanStack Solid Query.
  - The page: the Outrider mark and name, the running version from `/healthz`, a three-way theme control (System, Light, Dark) built as the primitives RadioGroup per HRW 4.3 and 6.5, with `@lucide/solid` icons, one line of copy saying scans arrive in a later version. HRW tokens, self-hosted fonts, light and dark.
  - `web` target steps: `npm ci` (skipped when `package-lock.json` is unchanged since the last success, via a stamp file inside the `node_modules` volume), `npx tsc --noEmit`, `npx biome ci .`, `npx vitest run`, `npx vite build`, all with `cwd=src/web`.
  - `package.json` pins `@biomejs/biome` to `BIOME_VERSION` exactly, and `biome.json` sets `"semicolons": "asNeeded"`.
  - Stack per HRW section 2 as adapted in Task 2 (ruling R6): Solid 2 with `@solidjs/web`, `@solidjs/vite-plugin`, solid-ui 1.0 via `solidui-cli`, TanStack Solid Query 6, `@solidjs/router`, `@lucide/solid`, Tailwind v4, `@solidjs/testing-library` for Solid 2. Pin every version exactly.

- [ ] **Step 1: Draw the icon.** An original mark for Outrider (a scout or rider ahead of a line, kept simple), one colour on transparent, legible at 64 px. Export `outrider-512.png` from the SVG inside the build container or with a pinned converter.
- [ ] **Step 2: Scaffold** with npm inside the build container (`python make.py` has no npm passthrough, so use `docker run --rm -v <repo>:/workspace -w /workspace/src/web outrider-build:local npm ...` with the same named `node_modules` volume as `CACHE_VOLUMES`). Generate the primitives with the chosen Solid port's CLI.
- [ ] **Step 3: Write the failing tests.**

```tsx
test("shows the running version", async () => {
  mockFetch({ status: "ok", version: "0.1.0" })
  render(() => <App />)
  expect(await screen.findByText("0.1.0")).toBeInTheDocument()
})

test("choosing Dark sets the dark class and remembers it", async () => {
  render(() => <App />)
  await userEvent.click(screen.getByRole("radio", { name: "Dark" }))
  expect(document.documentElement.classList.contains("dark")).toBe(true)
  expect(localStorage.getItem("outrider.theme")).toBe("dark")
})

test("readTheme falls back to system when storage throws", () => {
  stubLocalStorageThrowing()
  expect(readTheme()).toBe("system")
})
```

- [ ] **Step 4: Run** `python make.py test web`. Expected: FAIL.
- [ ] **Step 5: Implement** the page, theme and health query. CSS goes through the `@SC@` placeholder script.
- [ ] **Step 6: Run** `python make.py check web` then `python make.py check server` (the server now embeds the real UI). Expected: both pass.
- [ ] **Step 7: Owner look (HRW 1.3).** Run the binary with the built UI, screenshot the page in both themes plus the icon at 512 and 64 px, and show them to the owner. Wait for the owner's yes before committing.
- [ ] **Step 8: Commit** `Add the icon and the Solid placeholder page with the web gate`.

---

### Task 9: Outrider image, compose file, repo checks and smoke

**Files:**
- Create: `deploy/outrider/Dockerfile`, `compose.yaml`, `.env.example`, `deploy/scanners/scanners.toml`, `tools/make/images.py`, `tools/make/smoke.py`
- Modify: `tools/make/gate/repo.py` (add hadolint, actionlint, compose config), `tools/make/cli.py` (register `images`, `smoke`)
- Test: `tools/make/tests/test_smoke.py`, `tools/make/tests/test_images.py`

**Interfaces:**
- Consumes: `GO_IMAGE`, `NODE_IMAGE`, `DISTROLESS_IMAGE` from the manifest, the web build from Task 8, `outrider healthcheck` from Task 7.
- Produces:
  - Dockerfile stages: web build on `NODE_IMAGE` (`npm ci`, `vite build`), Go build on `GO_IMAGE` (`CGO_ENABLED=0 GOAMD64=v1 go build -trimpath` with the buildinfo ldflags), final on `DISTROLESS_IMAGE` with the binary at `/outrider`, `USER nonroot`, `EXPOSE 8730`, `ENTRYPOINT ["/outrider"]`, build args `OUTRIDER_VERSION`, `OUTRIDER_COMMIT`, `OUTRIDER_BUILD_TIME`, and the OCI labels from Global Constraints with `source` and `url` `https://github.com/0xntpower/Outrider`.
  - `images.ImageSpec(name: str, dockerfile: str, repository: str)`, `images.IMAGES` holding `outrider`. `images.image_tags(spec: ImageSpec, version: str) -> list[str]` returns `<repository>:<version>` and `<repository>:latest`. `make.py images --version <v> [--commit <sha>]` builds every image into the local daemon with both tags. It never pushes.
  - `compose.yaml`: project `outrider`, an `x-logging` anchor (json-file, `max-size: "10m"`, `max-file: "3"`), service `outrider` with `image: ghcr.io/0xntpower/outrider:${OUTRIDER_VERSION:-latest}`, `container_name: outrider`, `restart: unless-stopped`, `ports: ["${OUTRIDER_BIND:-127.0.0.1}:${OUTRIDER_PORT:-8730}:8730"]`, `volumes: ["${OUTRIDER_DATA:-./data}:/data"]`, `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit: 512m`, `memswap_limit: -1`, `stop_grace_period: 20s`, healthcheck `["CMD", "/outrider", "healthcheck"]` (interval 30s, timeout 5s, retries 3, start period 10s), label `net.unraid.docker.icon: https://raw.githubusercontent.com/0xntpower/Outrider/main/assets/outrider-512.png`.
  - `.env.example`: every variable above with its default and one line on each. It says the data directory must be writable by uid 65532 (ponytail: nothing writes there until the first stateful feature, which owns the ownership story).
  - `deploy/scanners/scanners.toml`: a header comment documenting one `[[scanner]]` table per scanner with `name`, `image`, `releases` (`github:<owner>/<repo>` or `registry`), `channel` (`lts` or `stable`), `version`, `digest`, and no entries.
  - `smoke.smoke_override(project: str, services: Sequence[str]) -> str` returns compose YAML that gives each service `container_name: <service>-<project>` and `ports: !reset []`. `smoke.parse_health(body: str) -> str` returns the version or raises `ValueError`. `smoke.run_smoke(root: Path, version: str, timeout_s: float) -> bool` brings the set up under project `outrider-smoke-<random hex>` with the override, a temp data dir and `OUTRIDER_VERSION=<version>`, waits for every service healthy, runs `docker compose exec -T outrider /outrider healthcheck`, checks the version, and always tears down with `down -v`. `make.py smoke --version <v>`.
  - `repo` target gains: `actionlint` on `.github/workflows` (skipped when the directory does not exist yet), `hadolint` on every `deploy/**/Dockerfile`, and `docker compose -f compose.yaml --env-file <empty temp file> config -q`.

- [ ] **Step 1: Write the failing tests.**

```python
def test_smoke_override_renames_every_service_and_drops_ports():
    doc = smoke.smoke_override("outrider-smoke-ab12", ["outrider"])
    assert "container_name: outrider-outrider-smoke-ab12" in doc
    assert "ports: !reset []" in doc
    assert "container_name: outrider\n" not in doc

def test_parse_health_reads_version():
    assert smoke.parse_health('{"status":"ok","version":"0.1.0"}') == "0.1.0"

def test_parse_health_rejects_bad_status():
    with pytest.raises(ValueError):
        smoke.parse_health('{"status":"starting","version":"0.1.0"}')

def test_image_tags_are_version_and_latest():
    spec = images.IMAGES[0]
    assert images.image_tags(spec, "0.1.0") == ["ghcr.io/0xntpower/outrider:0.1.0", "ghcr.io/0xntpower/outrider:latest"]
```

- [ ] **Step 2: Run** `python make.py test buildtools`. Expected: FAIL.
- [ ] **Step 3: Implement** the Dockerfile, compose file, `.env.example`, manifest, images, smoke and repo steps.
- [ ] **Step 4: Run the whole thing.**

Run: `python make.py check all`, then `python make.py images --version 0.1.0`, then `python make.py smoke --version 0.1.0`.
Expected: `ALL CHECKS PASSED`, both tags in `docker images`, smoke reports healthy at `0.1.0`, and `docker ps -a --filter name=smoke` is empty afterwards.

- [ ] **Step 5: Commit** `Add the Outrider image, compose file, repo checks and the smoke test`.

---

### Task 10: Release checks and notes

**Files:**
- Create: `tools/make/release.py`
- Modify: `tools/make/cli.py` (register `release-check`, `release-notes`)
- Test: `tools/make/tests/test_release.py`

**Interfaces:**
- Produces: `release.parse_semver(text: str) -> tuple[int, int, int] | None` (accepts `X.Y.Z` and `vX.Y.Z`, rejects pre-releases and anything else), `release.newest_tag(tags: Iterable[str]) -> tuple[int, int, int] | None` (ignores tags `parse_semver` rejects), `release.notes_for(version: str, changelog: str) -> str | None` (the text under `## <version>` up to the next `## `, stripped, `None` when missing or empty), `release.release_problems(version: str, tags: Iterable[str], changelog: str) -> list[str]`. `make.py release-check` reads `VERSION`, `git tag --list "v*"` and `CHANGELOG.md` and exits 1 with each problem. `make.py release-notes [--version v]` prints the notes.

- [ ] **Step 1: Write the failing tests.**

```python
def test_newest_tag_ignores_prereleases_and_junk():
    assert release.newest_tag(["v0.1.0", "v0.2.0-rc1", "latest", "v0.1.10"]) == (0, 1, 10)

def test_version_must_be_above_newest_tag():
    assert release.release_problems("0.1.0", ["v0.1.0"], CHANGELOG_010)

def test_rerun_of_published_version_refuses():
    problems = release.release_problems("0.1.0", ["v0.1.0", "v0.0.9"], CHANGELOG_010)
    assert any("0.1.0" in p for p in problems)

def test_first_release_with_no_tags_passes():
    assert release.release_problems("0.1.0", [], CHANGELOG_010) == []

def test_missing_changelog_section_is_a_problem():
    assert release.release_problems("0.2.0", ["v0.1.0"], CHANGELOG_010)

def test_notes_for_returns_the_section():
    assert release.notes_for("0.1.0", CHANGELOG_010).startswith("First build")

def test_invalid_version_file_is_a_problem():
    assert release.release_problems("0.1", [], CHANGELOG_010)
```

- [ ] **Step 2: Run** `python make.py test buildtools`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python make.py check buildtools` then `python make.py release-check`. Expected: pass, and the check passes on this repo (no tags yet).
- [ ] **Step 5: Commit** `Add release checks and release notes`.

---

### Task 11: CI, release workflow and Dependabot

**Files:**
- Create: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/dependabot.yml`

**Interfaces:**
- Consumes: `make.py check all`, `make.py release-check`, `make.py images`, `make.py smoke`, `make.py release-notes`, `container.CI_RUN_VAR` and `CI_RUN_LABEL`.
- Produces: a CI job named `gate` (the release guard looks up this name).

- [ ] **Step 1: `ci.yml`.** Triggers: `pull_request` with `branches: [main]`, and the job runs only when `github.head_ref == 'dev'`, plus `workflow_dispatch`. `permissions: contents: read`. `concurrency` per ref with cancel. Job `gate` on `[self-hosted, beast-outrider]`, `timeout-minutes: 45`, env `OUTRIDER_CI_RUN: ${{ github.run_id }}-${{ github.run_attempt }}` and `OUTRIDER_BUILD_CGROUP_PARENT: /ci`. Steps: checkout (pinned SHA), `python3 make.py check all`, `python3 make.py release-check` (pull requests only), and an `if: always()` step removing containers labelled `outrider-ci-run=$OUTRIDER_CI_RUN`.
- [ ] **Step 2: `release.yml`.** Trigger: `push` to `main`. `permissions: contents: write, packages: write, pull-requests: read, checks: read`. `concurrency: release` without cancel. One job on `[self-hosted, beast-outrider]`, the same env. Steps in order:
  1. Checkout with full history and tags.
  2. Guard: find the pull request for `github.sha` with `gh api repos/${{ github.repository }}/commits/${{ github.sha }}/pulls`. Require exactly one, merged, head `dev`. Require its head commit's `gate` check run to have concluded `success` (`gh api repos/.../commits/<head>/check-runs`). Fetch the head and require `git rev-parse <sha>^{tree}` to equal `git rev-parse <head>^{tree}`. Then `python3 make.py release-check`. Any failure stops the job with an `::error::` naming the reason.
  3. `python3 make.py images --version "$(cat VERSION)" --commit "$GITHUB_SHA"`.
  4. `python3 make.py smoke --version "$(cat VERSION)"`.
  5. `docker login ghcr.io` with `GITHUB_TOKEN` through `--password-stdin`, push both tags, `docker logout ghcr.io` in an `always()` step.
  6. Create tag `v<VERSION>` at `github.sha` and the GitHub Release with `gh release create`, the notes from `make.py release-notes`, and `compose.yaml` plus `.env.example` attached.
  7. Remove the run's containers, as in CI.
- [ ] **Step 3: `dependabot.yml`.** `gomod` in `/src/server`, `npm` in `/src/web` with `ignore: [{dependency-name: "@biomejs/biome"}]`, `github-actions` in `/`. All weekly, `target-branch: dev`, one group per ecosystem.
- [ ] **Step 4: Run** `python make.py check repo`. Expected: actionlint passes on all three files.
- [ ] **Step 5: Commit** `Add CI, the release workflow and Dependabot`.

---

### Task 12: Claude Code workspace

**Files:**
- Create: `CLAUDE.md`, `.claude/settings.json`, `.claude/hooks/post-edit-goimports.js`, `.claude/hooks/post-edit-govet.js`, `.claude/hooks/post-edit-biome.js`, `.claude/commands/goupgrade.md`, `.claude/commands/fix-dependabot-alerts.md`, `.claude/commands/scanner-upgrade.md`

- [ ] **Step 1: `CLAUDE.md`** from Voltz's `origin/dev` `CLAUDE.md`, keeping and dropping exactly what the spec's "Claude Code workspace" section lists. Paths, targets, commands and the repo slug become Outrider's. The TypeScript rules become Solid rules matching Task 2's HRW. Add the humanize-hook note from Global Constraints. Add a release rule: a release that changes `compose.yaml` says so at the top of its `CHANGELOG.md` section, with the step to fetch the new file. Add a short "Before the repo goes public" list: remove the Beast runner and move CI to `ubuntu-latest`, make the GHCR packages public, turn on CodeQL, secret scanning and push protection, and remove the standards' last Foresee mentions.
- [ ] **Step 2: `.claude/settings.json`** from Voltz's, without the protobuf guard and with the three hooks pointing at this repo's paths (`src/server`, `src/web`).
- [ ] **Step 3: The hooks** from Voltz's, adapted to `src/server` and `src/web`. They stay best-effort.
- [ ] **Step 4: `/goupgrade` and `/fix-dependabot-alerts`** from Voltz's, adapted: slug `0xntpower/Outrider`, worktrees under `.claude/worktrees/`, `make.py pin-images` for the Go image, ecosystems gomod, npm and github-actions, npm only inside the build container, the local gate (`make.py check all`) before the pull request into `dev`, since CI runs only on `dev` into `main`.
- [ ] **Step 5: `/scanner-upgrade`** with the nine steps of the spec's "/scanner-upgrade" section, written as the Voltz commands are (frontmatter `description`, numbered steps, exact commands). State that most scanners have no LTS line, so the channel rule decides. Name `make.py scanners test <name>` as the contract-test entry point that arrives with the first scanner, and stop at step 3 while `scanners.toml` is empty.
- [ ] **Step 6: Run avoid-ai-writing** on `CLAUDE.md` and the three command files, and apply its rewrite.
- [ ] **Step 7: Verify.**

Run: `node -e "JSON.parse(require('fs').readFileSync('.claude/settings.json', 'utf8'))"`, then `echo '{"tool_input":{"file_path":"src/server/cmd/outrider/main.go"}}' | node .claude/hooks/post-edit-govet.js`
Expected: the JSON parses, the hook exits 0.
Run: `grep -o "make.py [a-z-]*" CLAUDE.md .claude/commands/*.md | sort -u`
Expected: every command named exists in `python make.py -h`, except `scanners test`, which `/scanner-upgrade` marks as arriving later.

- [ ] **Step 8: Commit** `Add the Claude Code workspace`.

---

### Task 13: README

**Files:**
- Create: `README.md`

- [ ] **Step 1: Write it** with these sections: what Outrider is (one paragraph, the repo description's idea), status (early, nothing scans yet), install with Docker Compose on any host (download `compose.yaml`, optional `.env`, `docker compose up -d`, open `http://127.0.0.1:8730`), install on Unraid through Compose Manager, updating (pull and up, and the release-notes rule for compose changes), the warning that Outrider makes requests to any address it is given so it must stay private, developing (`python make.py -h`, `check all`, Docker and Python as the only prerequisites), license. The icon at the top.
- [ ] **Step 2: Run avoid-ai-writing** on it and apply the rewrite.
- [ ] **Step 3: Check every command in it** against the real files (`compose.yaml` path, port, `make.py` commands).
- [ ] **Step 4: Commit** `Add the README`.

---

### Task 14: Beast runner (Tier 2, ask the owner first)

**Files on Beast:**
- Create: `/mnt/user/appdata/compose-stacks/github-runner-outrider/` (`compose.yaml`, `.env`, `name`, `description`, `icon_url`, `autostart`), `/mnt/user/appdata/github-runner-outrider/runner-state/`, `/mnt/cache/appdata/github-runner-outrider/work/`
- Create: a note `notes/2026-12-02-github-runner-outrider.md` and a runbook entry where Beast's runner stacks are documented

- [ ] **Step 1: Ask the owner** for the go-ahead (new compose stack on Beast).
- [ ] **Step 2: Read** `/mnt/user/appdata/compose-stacks/github-runner-socials/compose.yaml` and its runbook, and write the new `compose.yaml` locally then `scp` it: the same pinned `myoung34/github-runner` image, `container_name: github-runner-outrider`, `cgroup_parent: /ci`, `network_mode: bridge`, `RUNNER_SCOPE: repo`, `REPO_URL: https://github.com/0xntpower/Outrider`, `RUNNER_NAME: beast-outrider`, `LABELS: beast-outrider`, `OUTRIDER_BUILD_CGROUP_PARENT: /ci`, work dir on `/mnt/cache/appdata/github-runner-outrider/work` mounted at the same path, persisted registration with `DISABLE_AUTOMATIC_DEREGISTRATION`, the Docker socket, labels `com.beast.service`, `com.beast.category: ci` and the GitHub Actions icon.
- [ ] **Step 3: Write the token without showing it.**

```bash
{ printf 'RUNNER_TOKEN='
  gh api -X POST repos/0xntpower/Outrider/actions/runners/registration-token --jq .token
} | ssh beast 'umask 077 && cat > /mnt/user/appdata/compose-stacks/github-runner-outrider/.env'
```

- [ ] **Step 4: Start it** through Compose Manager's `compose.sh -cup`, then confirm `python3 --version` and `docker version` work inside the runner container.
- [ ] **Step 5: Verify registration.**

Run: `gh api repos/0xntpower/Outrider/actions/runners --jq '.runners[] | "\(.name) \(.status) \([.labels[].name])"'`
Expected: `beast-outrider online` with the `beast-outrider` label.

- [ ] **Step 6: Document** the note and runbook entry, including that the runner must be removed before the repo goes public.

---

### Task 15: GitHub settings and the first release

- [ ] **Step 1: Push** `dev` (`git push origin dev`).
- [ ] **Step 2: Turn on** Dependabot alerts and security updates: `gh api -X PUT repos/0xntpower/Outrider/vulnerability-alerts` and `gh api -X PUT repos/0xntpower/Outrider/automated-security-fixes`.
- [ ] **Step 3: Open the release pull request:** `gh pr create --base main --head dev --title "Release 0.1.0" --body "<the 0.1.0 changelog section>"`. Watch the `gate` job on `beast-outrider` until it passes. Fix any failure on `dev` and push again.
- [ ] **Step 4: Merge with a merge commit** (`gh pr merge --merge`). The tree-equality guard depends on it.
- [ ] **Step 5: Watch `release.yml`** to the end.

Run: `gh release view v0.1.0 --json tagName,assets --jq '.tagName, [.assets[].name]'` and `gh api /user/packages/container/outrider/versions --jq '.[0].metadata.container.tags'`
Expected: `v0.1.0` with `compose.yaml` and `.env.example`, and the tags `0.1.0` and `latest`.

---

### Task 16: Install on Beast and prove an update (Tier 2, ask the owner first)

- [ ] **Step 1: Ask the owner** for the go-ahead (new stack and a new Tailscale Serve port), and ask them to create a classic GitHub token with only `read:packages` and run `docker login ghcr.io -u 0xntpower` on Beast themselves. The login persists through `/root/.docker`.
- [ ] **Step 2: Stack `outrider`** in `/mnt/user/appdata/compose-stacks/outrider/`: the release's `compose.yaml`, an `.env` with `OUTRIDER_DATA=/mnt/user/appdata/outrider/data`, and a `compose.override.yaml` that resets `outrider`'s ports, adds the nginx owner gate service (`container_name: outrider-gate`, `NGINX_IMAGE`, publishing `127.0.0.1:8730:8730`, `gate.conf` mounted read-only), and sets the WebUI (`https://outrider.example.ts.net:8730/`) and shell labels. `gate.conf` is ZAP's gate (`/mnt/user/appdata/compose-stacks/zaproxy/gate.conf`) with its own origin `https://outrider.example.ts.net:8730` and upstream `http://outrider:8730`, written through the `@SC@` script. Compose Manager files `name`, `description`, `icon_url`, `autostart=true`. Icon at `/boot/config/claude-context/icons/outrider-icon.png`, copied into both icon caches now.
- [ ] **Step 3: Tailscale Serve.** Back up the Serve state to `claude-context/backups/`, then `tailscale serve --bg --https=8730 http://127.0.0.1:8730`.
- [ ] **Step 4: Start** with `compose.sh -cup` and verify as the ZAP runbook does: `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8730/` gives 403, the same with the owner's `Tailscale-User-Login` gives 200, and `https://outrider.example.ts.net:8730/` shows the page with version `0.1.0` in the browser.
- [ ] **Step 5: Prove an update.** On `dev`: `VERSION` to `0.1.1`, a `## 0.1.1` changelog section ("Checks that a release reaches installations."), push, release pull request, merge, release. Then on Beast run Compose Manager's update check (`include/Exec.php` action `checkStackUpdates`) and expect `outrider` flagged, apply the update, and expect `/healthz` to report `0.1.1`.
- [ ] **Step 6: Document** `notes/2026-12-02-outrider-stack.md` and `runbooks/Beast_outrider_runbook.md` (path of a request, gate rules, update, checks, undo with `tailscale serve --https=8730 off`).
