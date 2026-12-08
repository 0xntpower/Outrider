# Golden rule, highest priority

Quality is non-negotiable and always beats convenience:

- **Read before you write, and understand the whole picture first.** Before editing any code, read what's around it: the rest of the file, related modules, the callers, and how the piece you're touching fits into the larger structure. Never edit in isolation. Learn the existing patterns, conventions and intent before changing anything.
- **Fix root causes, never symptoms.** No band-aid patches, no swallowing errors, no working around a bug instead of fixing it. If you catch yourself patching over a problem, stop and fix the underlying cause.
- **Stay within the explicitly requested scope.** Fix root causes within that scope. If a proper fix needs broader work, explain the dependency and the changes you propose, then wait for explicit approval before going ahead. Related issues, acceptance criteria or nearby defects are not blanket authorization to change other repositories, shared APIs, toolchains or repository-wide configuration. Never use scope discipline as a reason to apply a band-aid.
- **Write production-grade code**: correct, complete, edge cases and errors handled, no stubs, no leftover TODOs, no dead code.
- **Never trade quality for speed.** If the faster path is worse, take the slower one.
- **Simplicity is quality, not its opposite.** "No shortcuts" means no lazy shortcuts. It does not mean over-engineering. Prefer the simplest solution that fully solves the problem. No speculative abstraction, no gold-plating, no complexity that isn't needed.
- **Ask before publishing GitHub text.** Get explicit approval before posting comments or creating or editing issue or pull request text. A request to read an issue or implement its code changes does not authorize publishing updates. Running one of the maintenance commands below is approval for the pull requests that command opens.

This rule takes precedence over every other instruction here. If anything conflicts with it, this rule wins.

# Outrider: project instructions

Outrider is a self-hosted orchestrator that drives several web security scanners against a target as one scan and hands back one readable report. It ships as a Docker Compose app: a Go server with the Solid UI embedded in it, an egress proxy that runs twice, once direct and once in Tor mode, a Tor client, and one container per bundled scanner. The bundled scanners are ZAP, nuclei, testssl.sh and feroxbuster, and nuclei's container also carries katana, which crawls the site for nuclei at Attack.

`outrider` serves the dashboard, the JSON API under `/api/v1` and an MCP server for agents at `/mcp`, keeps sites, scans, findings and dismissals in SQLite under `/data`, and runs one scan at a time with every scanner side by side. It shares no network with the scanners. It hands each scanner its job through that scanner's job volume, and publishes the running scan's scope to its route's egress through that egress's scope volume (`scope` for `outrider-egress`, `scope-tor` for `outrider-egress-tor`), after clearing the other's. Each scanner container runs `outrider-runner`, which idles until a job lands, runs the tool for it, and writes back the job's status and its normalized findings. The scanners sit on an internal network whose only exits are the two egresses, of which the scan's route picks one. A direct scan leaves through `outrider-egress`, a forward proxy that admits the scope's hosts, and in an Attack scan nuclei's out-of-band servers, only at public addresses, refuses everything else, and logs each refused destination, and each start URL's host and port it could not reach, for the server to read. Egress writes no page of its own for a scanner to read as the site's: a plain HTTP request it refuses or cannot carry finds its connection closed without an answer. A Tor scan leaves through `outrider-egress-tor`, the same proxy in Tor mode, which resolves no name and hands each connection it admits to the Tor client `outrider-tor`. The server reaches `outrider-tor` only through Tor's control socket on the `tor-control` volume: it checks there that Tor has finished bootstrapping and sees its own network live (`network-liveness`) before a Tor scan writes any job, and again while one runs, records the exits the scan's circuits use, and asks Tor for new circuits as the scan ends.

**Outrider scans any public site it is given, attack payloads included.** A reachable instance is an attack tool for whoever reaches it, so nothing in this repo may expose an instance beyond its owner. `compose.yaml` publishes on `127.0.0.1` by default, and that default stays. The server has no login. Its guard (`internal/platform/httpguard`) answers only a loopback Host or one `OUTRIDER_HOSTS` lists, and refuses cross-site writes.

**A Tor scan fails closed, everywhere.** No code path sends a Tor scan's traffic through `outrider-egress` or from the server, after any error: a Tor failure ends the scan or leaves its requests failing, and never falls back to a direct connection. The Tor egress never resolves a name and dials nothing but Tor's SOCKS port. The server makes no outbound request of its own, and its Tor control client speaks only on the Unix socket. A Tor scan never carries a session, and its exits never reach the export.

## Repository layout

```
make.py                     build CLI bootstrap, the work lives in tools/make/
tools/make/                 build CLI package, gate target buildtools
src/server/                 Go module "outrider", laid out per HRA: cmd/outrider (the server),
                            cmd/outrider-egress (the proxy), cmd/outrider-runner (the runner in
                            each scanner image) and internal/, the MCP server in
                            internal/transport/mcp
src/web/                    Solid app (Vite, strict TypeScript, Tailwind v4), built into
                            src/server/internal/webui/dist/ and embedded by the server
deploy/build/Dockerfile     the gate container, outrider-build:local
deploy/outrider/Dockerfile  the Outrider image
deploy/egress/Dockerfile    the egress image, which both egress services run
deploy/tor/                 the Tor client image: Dockerfile, torrc and entrypoint.sh
deploy/scanners/            scanners.toml, the upstream pin of each scanner, and per scanner a
                            directory with its image's Dockerfile, the files it copies in or
                            patches with, and its contract tests' expect.toml
deploy/testtarget/          the deliberately vulnerable site that smoke and the contract tests
                            scan, never shipped
deploy/faketor/             the fake Tor (tools/make/faketor.py) that the test stacks run in
                            place of outrider-tor, never shipped
compose.yaml                the install
.env.example                every compose setting with its default
assets/                     the icon: outrider.svg and outrider-512.png
docs/standards/             HRA, HRG, HRP, HRW
docs/superpowers/           specs/ and plans/
.claude/                    settings, edit hooks, slash commands
.github/                    workflows/ci.yml, workflows/release.yml, dependabot.yml, actionlint.yaml
VERSION, CHANGELOG.md       the release version and its notes
```

## Build CLI (`make.py`)

Every build, lint, test and release step goes through `make.py` at the repo root. `python make.py -h` lists the commands.

```bash
python make.py check [target]        # Every gate step of the target (default: all)
python make.py lint [target]         # The lint steps only
python make.py test [target]         # The test steps only
python make.py build [target]        # The build steps only
python make.py pins                  # Check every pin against tools/make/tool-versions.env
python make.py pin-images [KEY ...]  # Move image digests to what their tags name now
python make.py images --version <v> [--commit <sha>]  # Build every image into the local daemon, tagged <v> only
python make.py smoke --version <v>   # Start compose.yaml's set from the <v> images and scan the test target
python make.py scanners test <name|all> [--version <v>]  # A scanner's contract tests on the <v> images (default: VERSION)
python make.py release-check         # Check VERSION is above every v* tag and has CHANGELOG.md notes
python make.py release-notes [--version <v>]  # Print a version's CHANGELOG.md notes (default: VERSION)
python make.py list                  # List the gate targets
python make.py clean [--all]         # Remove _dist/ and the cache volumes (--all: the build image too)
```

The targets, in gate order:

| Target | Path | Steps |
|--------|------|-------|
| `repo` | the whole tree | pins, actionlint on the workflows (shellcheck on their `run:` scripts), hadolint on every Dockerfile under `deploy/`, `docker compose config` on `compose.yaml`, and the invariants of its networks, mounts and settings (`tools/make/composecheck.py`) |
| `server` | `src/server` | `go vet`, `go build`, golangci-lint, `go test -race`, govulncheck, nilaway |
| `web` | `src/web` | `npm ci`, `tsc --noEmit`, `biome ci`, `vitest run`, `vite build` |
| `buildtools` | `make.py`, `tools/make` | `mypy --strict`, pyright in strict mode, `ruff check`, `ruff format --check`, pytest |

`all` runs every target. The repo is small enough that `check all` is the normal check.

### The build container

Every command except `clean` re-executes inside `outrider-build:local`, built from `deploy/build/Dockerfile`, on every OS. Host prerequisites are Docker, and Python 3.11 or later for the bootstrap alone. There is no native path and no bypass. `OUTRIDER_IN_CONTAINER=1` is the in-container sentinel, not a setting. `clean` runs on the host because it removes the volumes the container mounts.

- The image carries a hash of the Dockerfile and `tool-versions.env` as a label, and `make.py` rebuilds it when either changes. The first run after a manifest edit takes several minutes. That is a rebuild, not a hang.
- The repo is bind-mounted at `/workspace`. Only `images`, `smoke`, `scanners` and `pin-images` get the host's Docker socket, through the `docker` flag on their `CommandSpec` in `cli.py`. The socket is root on the host to whoever holds it, and the gate runs third-party npm code, so every other command runs without it. `src/web/.npmrc` sets `ignore-scripts`, so no dependency runs code when it installs.
- The Go module, Go build, golangci-lint and npm caches are named volumes shared by every checkout of one user. `src/web/node_modules` is a volume per checkout, named from a hash of the checkout's path, because `npm ci` empties the tree before it installs and a shared volume would vanish under another worktree's gate. `make.py clean` removes them all.
- On a Linux host the container runs as the host's uid. Docker Desktop runs it as root.
- Inside the container `make.py` takes SIGTERM, which `docker stop` sends through tini, and SIGHUP as it takes Ctrl-C, so a stopped or hung-up run still takes its test stacks down before it exits. The container's `--stop-timeout` gives that 120 s, since docker stop's own grace killed `make.py` halfway through the teardown.
- `OUTRIDER_BUILD_CGROUP_PARENT` puts every container `make.py` starts, and the steps of every image it builds, `outrider-build:local` included, under one cgroup, which is how Beast's CI memory cap reaches them. `OUTRIDER_CI_RUN` labels them, and a test stack's networks and volumes, so a CI job can remove what a cancelled run left behind. Both are unset outside CI.

### What the gate holds you to

The gate is the same on a workstation and in CI: same container, same pinned tools, same steps. Every step blocks. A failing step does not stop the run, so one run shows every problem. A target whose `go.mod` or `package.json` is missing fails on a single step that names the file.

- `tools/make/tool-versions.env` pins Go, Node, biome, every base image (as `repo:tag@sha256:<index digest>`) and every gate tool the build image installs. The web tools come from `src/web/package-lock.json`. `make.py pins`, the first step of every `check`, fails when a consumer drifts from it: the `go` line in `src/server/go.mod`, each Dockerfile's `ARG <KEY>_IMAGE=` default and literal `FROM` image, and the `@biomejs/biome` version in `src/web/package.json` with the `$schema` URL in `biome.json`. It also fails when the manifest's `GO_IMAGE` tag does not start with `golang:<GO_VERSION>-` or its `NODE_IMAGE` tag with `node:<NODE_VERSION>-`.
- A scanner's upstream build is pinned in `deploy/scanners/scanners.toml` instead, with nuclei's templates release and feroxbuster's SecLists wordlists beside it. `deploy/scanners/<name>/Dockerfile` takes an upstream image as `ARG SCANNER_IMAGE=<image>@<digest>`, or, for feroxbuster, whose image lags its releases, the release file it builds from as `ARG SCANNER_VERSION`, `ARG RELEASE_FILE` and `ARG RELEASE_FILE_SHA256`. nuclei's takes the templates as `ARG TEMPLATES_VERSION` and `ARG TEMPLATES_SHA256`, and feroxbuster's the wordlists as `ARG WORDLISTS_VERSION`, `ARG WORDLIST_SAFE_SHA256` and `ARG WORDLIST_ATTACK_SHA256`. A tool baked into a scanner's image, a `[[scanner.tool]]` table of its entry as katana is of nuclei's, is built in a stage of the Go image from its release's source archive, which comes in as `ARG <NAME>_SOURCE_TAG` and `ARG <NAME>_SOURCE_SHA256`, with `deploy/scanners/<scanner>/<tool>.patch` applied when there is one. katana carries `katana.patch`, which bounds four waits 1.9.0 leaves without a deadline and writes each bound that fires on its own timer to a file the nuclei adapter reads, so a crawl that gave up on a page ends its job timed out. `make.py pins` holds each to the scanner's entry, and fails on an entry with no Dockerfile. The Tor client's Debian package and the SHA-256 of its repository's signing key are the `[tor]` table of the same file, which `deploy/tor/Dockerfile` takes as `ARG TOR_PACKAGE` and `ARG TOR_KEYRING_SHA256` and `make.py pins` holds to it.
- `src/server/go.mod` carries only the `go` line, equal to `GO_VERSION`. Go treats a `toolchain` line equal to the `go` line as redundant, so do not add one.
- Dockerfiles take each base image as `ARG <KEY>_IMAGE=<repo:tag@sha256:...>` and `FROM ${<KEY>_IMAGE}`. A digest moves through `make.py pin-images`, never by hand.
- The web target's `npm ci` runs only when `package.json` or `package-lock.json` changed since the last successful install into that checkout's volume. A stamp inside `node_modules` hashes both files.
- nilaway runs with `-include-pkgs=outrider`. It reports nil flows inside the module and does not trace a nil that starts outside it.
- `biome ci` fails on errors. The Solid domain is on at `all` and four Solid rules are raised to error, so destructured props and a list built with `Array.map` fail the gate. A rule biome rates as a warning prints without failing, so the TypeScript rules below bind whatever level biome gives them.
- actionlint checks every workflow, and the image's shellcheck checks their `run:` scripts. `.github/actionlint.yaml` declares the runner label.
- The compose step validates `compose.yaml` with an empty env file, as a fresh install reads it, and fails on anything compose writes to stderr. Compose reports a variable with no value and no default only as a warning, so this is what catches one.
- The compose invariants step renders `compose.yaml` the same way, as JSON, and fails with one line for each rule of the layout below that the file breaks: which networks each service joins and which are internal, that only `outrider-egress` and `outrider-tor` join one with a route out besides `outrider`'s `default`, `tor-link`'s one pinned subnet with the Tor services' fixed addresses in it and the settings that name them, that `outrider-egress-tor` runs in Tor mode and `outrider-egress` sets neither Tor variable, who mounts each named volume and whether read-only, that no service mounts anything but named volumes, `outrider`'s `/data` and its time-zone binds aside, that no named volume is `external`, names a `driver` but `local` or sets `driver_opts`, and the file declares no `secrets` or `configs`, and that no service but `outrider` sets a time zone, locale or proxy variable or mounts `/etc/localtime` or `/etc/timezone`. `tools/make/composecheck.py` holds the rules, and a change to the layout changes them in the same commit.
- `make.py images` tags each image `<repository>:<version>` only, and builds it with no provenance or SBOM attestation, so the pushed image is one amd64 manifest. Nothing tags `latest` on a daemon. The release pushes the version tag once smoke passed on it, then points the registry's `latest` at it with `docker buildx imagetools create --prefer-index=false`, which copies the same manifest. CI and the release untag the local version tag they built before they end, so Beast's shared daemon keeps only what its live install pulled.

### Who moves a pin

Every pin has one owner, so no automated pull request fights the drift check.

| Pin | Moved by |
|-----|----------|
| `GO_VERSION`, the Go image and `go.mod` | `/go-upgrade` |
| Base image digests in `tool-versions.env` | `python make.py pin-images` |
| Gate tools, `NODE_VERSION` with the Node image, `BIOME_VERSION` | a hand edit of `tool-versions.env`, with the fixes it causes in the same commit |
| Scanner images and release files, nuclei's templates, the tools baked into a scanner's image (katana) and feroxbuster's wordlists in `deploy/scanners/scanners.toml` | `/scanner-upgrade` only, so a scanner never moves outside its contract tests |
| Tor's package and signing key, the `[tor]` table in `deploy/scanners/scanners.toml` | `/scanner-upgrade`, at every Tor release and key republish, since each breaks every image build |
| Go modules, npm packages, GitHub Actions | Dependabot, weekly and grouped, into `dev` |

Dependabot never watches Dockerfiles, and it skips `@biomejs/biome`, whose version is `BIOME_VERSION`. Start a toolchain or gate tool bump in `tool-versions.env`, then let `make.py pins` name every consumer that drifted. Don't hunt for them by hand. After a `GO_VERSION` or `NODE_VERSION` bump it names that image's tag: move the tag in every copy of the reference, the manifest and each Dockerfile, keeping the old digest, then run `make.py pin-images GO_IMAGE` or `NODE_IMAGE` to move the digest in all of them.

### Smoke, the contract tests and the test target

`deploy/testtarget/` builds `outrider-testtarget:local`, a small nginx site whose weaknesses and probes `nginx.conf` names one by one: no security headers, a `Server` header with nginx's version, TLS 1.0 and 1.1 with weak ciphers, a served `/.git/config` and an unlinked `/web.config`, and a query parameter reflected unescaped. The home page loads a stylesheet from `static.third-party.invalid`, a third-party host that never resolves, and `static/app.js`, a bundle only a browser runs. It holds a made-up Stripe key, which the Dockerfile assembles from two halves so the whole key is never in the repo, writes `localStorage`, puts the URL fragment and `window.name` into the page unescaped, and requests `/api/js-only` from a path built at run time. `/contact` holds a POST form to `/contact/send` with a `<button type="submit">`, `/account` one to `/account/delete` whose only control is an `<input type="submit">` beside a hidden field, which a browser's click alone submits, then a POST form to `/logout` with a `<button>`, then a link to `/account/settings`, whose own link to `/account/settings/email` only a crawl that gets past the account page's forms follows. The home page links to `/logout` ("Log out"), where the logout form posts too, and to `/logoff` ("Done"), and both answer 200 to any method. It also links to `/fingerprint.html`, whose script sends `/fingerprint` what its browser shows a page about the host, its time zone, its languages and the ICE candidates WebRTC gathers, as a GET query the request log keeps whole. `/app/`, linked from nowhere, is a single-page catch-all that answers 200 to every path under it. `/never-loads-start.html`, also linked from nowhere and crawled only by hand, links to `/never-loads`, whose body nginx sends at one byte a second, a page that never finishes loading. nginx writes each request as a line of JSON to `/tmp/requests.log`, with its method, URI, `outrider_session` cookie and status, so a test sees what a scanner sent. A request nginx rejects at its request line or a header gets 400 before nginx reads its Cookie, so its line shows no session whatever was sent. They are fixed, so what each scanner finds in it stays stable. Smoke and the contract tests build it before each run, and it is never shipped.

- `make.py scanners test <name|all>` runs each scanner's contract tests on the images `make.py images` built. For every scanner at once, each in a test stack of its own of egress, the test target and that scanner, it plays the server's part: it writes the scope, submits one Safe and then one Attack job through the runner, and checks each job's rule ids against `deploy/scanners/<name>/expect.toml`. A job passes when it completed and found every rule its level lists, and finding more passes too. When `expect.toml` has `[observed]`, each job's final status must also carry what it names (`certificates`: at least one certificate the site served, `answers`: a total above zero), as testssl's names `certificates`. Every job carries a session, the cookie `outrider_session=contract-<16 random hex>`, so its scope is HTTPS on 443 alone, as a real session scan's is. The test target's request log must then show that the job asked for each path its level lists, posted no form at Safe, and sent the session on every request nginx did not answer 400 and asked for no logout path such as the home page's `/logout` (unless the file says `takes_session = false`, as testssl's does), and with `rate_check`, never more than its `rate` plus one in a second, or with `rate_burst` the burst it allows, `rate` times `rate_burst` rounded up, when that is more, as feroxbuster's limiter needs. With `fingerprint`, set at Attack for ZAP and nuclei, whose browsers run there alone, the job's browsers must have sent at least one fingerprint from `/fingerprint.html`, and each must show the time zone UTC, en-US first among its languages and no ICE candidate. The browsers keep one hardened configuration on both routes, so the check covers a Tor scan's browsers too. Each job runs at the test stack's 500 requests a second, as smoke's do, unless its level sets `rate`: ZAP's Attack runs at 50, so that the 200 requests a browser's first run of the test target's bundle fires at once fail the check if ZAP's rate limit misses its Client Spider's browser, and feroxbuster's Attack at 1,000, where its 175,529 requests take 3 minutes and its limiter still binds. The line that sums up a level with a rate check gives its busiest second against the allowance, and nuclei and feroxbuster, run with no limit, sent more than the allowance in a second. `scanners test all` took 3 min 40 s to 4 min 3 s in three runs when last measured (2026-12-07), against 25 min 23 s with the scanners run one after another, ZAP's Attack at 5 and feroxbuster's at 500. nuclei leaves out of a session job the templates that log in with digest authentication, whose requests its digest client sends without the session, and the three whose raw requests lack a Host line or pipeline a second request, which its unsafe client sends without it. Those three send nothing to a host without a dot, so the test target never shows them. Egress may have refused only the test target and `static.third-party.invalid`. The gate, CI and the release never run it. `/scanner-upgrade` runs it for every scanner it moves, and after a change to a scanner's image or adapter, or to egress, run it by hand.
- `make.py smoke --version <v>` starts the whole of `compose.yaml` from the `<v>` images, with the test target beside it, waits for every service to report healthy and checks that `/healthz` reports `<v>`. Then it adds the test target as a site through the API, runs a Safe scan of it directly and then one through Tor, and passes when each scan and every run in it completed, with a finding from each scanner in `scanners.toml` and no blocked warning, since the test target blocks nothing. It also fails when egress refused any destination but `static.third-party.invalid` listed as another site's, or could not reach a start URL's host and port, during the scan, so a real Safe scan of the test target stays inside its scope, and a scanner that probes outside it shows before a release. That host serves the home page's stylesheet, which only a browser asks for, and the Safe scan runs no browser, so smoke allows its refusal without expecting it. It fails too when the test target's request log holds a submission of the contact form or the account page's delete form, a POST to `/contact/send` or `/account/delete`, or one of them with its field (`message`, `confirm`) in its query, since Safe posts no form and both are POST forms. The scans carry no session, which keeps that path covered. The Tor scan goes through the fake Tor, and passes only when the fake's record of every SOCKS request and the stack's logs since it started show that nothing of it left outside Tor (the leak audit's T7): every SOCKS request named `testtarget` by name (address type 3) with one and the same user, the scan's nonce, the probe's password (`probe`) and an address on the scan network for each scanner were among the passwords, every request the test target served came from the fake's address on `tor-out`, by an access line of its own, and carried no session, `outrider-egress` logged no decision, and the scan lists the fake's exit, `fakeexit`. The test target's request log is emptied before the Tor scan starts, so its checks read that scan's requests alone. The test stack gives every scan job 500 requests a second (`OUTRIDER_TEST_REQUESTS_PER_SECOND`, which only make.py's test overrides set), so the direct scan took 1 min 39 s when measured, against 13 minutes at the 20 a second a real site gets, and the Tor scan through the fake took as long as the direct one beside it (1 min 38 s each, 2026-12-07). Smoke waits up to 25 minutes for each scan.
- Both run as a test stack (`tools/make/teststack.py`), which keeps them apart from a live install on the same daemon: a compose project with a random name, no published ports, no restarts, an empty env file in place of `.env`, no pulls, and `down --volumes` at the end whatever happened. Its five networks take five consecutive /24s of `10.236.0.0/16`, chosen at random and chosen again, up to five draws in all, while they overlap a network the daemon has, since a busy host has few address pools left and the contract tests start every scanner's stack at once. Egress admits the test target's subnet through `OUTRIDER_EGRESS_TEST_ALLOW_CIDR`, which only the generated test override sets, and egress logs a warning while it is set. A stack that runs `outrider-tor`, as smoke's does, runs the fake Tor (`tools/make/faketor.py`, built from `deploy/faketor/`) in its place, since tests cannot use the Tor network. The fake and the Tor egress take their `tor-link` addresses, and the settings that name them, from the stack's own subnets, so a stack never claims compose.yaml's `10.234.0.0/29`. The fake serves Tor's SOCKS port and control socket as the Tor egress and the server use them: its SOCKS port admits only the Tor egress's address, connects to a host it is given by name and refuses one given as an address, as `SafeSocks 1` makes Tor do, and its control socket reports bootstrapping done, the network live and a circuit for each SOCKS user, every one leaving through one made-up exit, `fakeexit`. It logs each CONNECT and each `SIGNAL NEWNYM` as a line of JSON for the test to read. The test target joins `tor-out`, where the fake reaches it by name, as an exit would.

## Branches, CI and releases

- `dev` is the default branch. Feature branches merge into `dev`. A pull request from `dev` into `main` is a release, and nothing but `dev` ever merges into `main`. Each release's merge commit lands on `main` only, so once the release run has published, merge `main` back into `dev` with a pull request from `main` into `dev` (it changes no file). Otherwise GitHub shows `main` ahead of `dev`.
- CI (`.github/workflows/ci.yml`) starts on its own only for pull requests from `dev` into `main`, and by hand through `workflow_dispatch`, on the Beast runner (`runs-on: [self-hosted, beast-outrider]`). A pull request runs `python3 make.py check all`, then `release-check`, then `images` and `smoke` at `VERSION`, so an image that does not build, start or complete a scan fails before the merge. A `workflow_dispatch` run stops after `check all`: it may check a branch whose `VERSION` is already released, and building that version on Beast would overwrite the local tag of a release the live install may run. Pull requests into `dev`, Dependabot's included, get no CI run. The local `python make.py check all` is their gate, so run it before anything merges into `dev`.
- Workflows call `make.py`. Never add hand-copied check steps to one.
- `VERSION` holds plain SemVer, `X.Y.Z`. A release raises it above the newest `v*` tag, and `CHANGELOG.md` gives it a `## X.Y.Z` section. `make.py release-check` checks both.
- `.github/workflows/release.yml` runs on every push to `main`. It publishes only when the push is the merge of one pull request from `dev` whose head passed the `gate` check and has this commit's tree, and `release-check` passes. Then it builds every image, runs `make.py smoke`, pushes each image's `<version>` to GHCR, points each image's `latest` at it, and creates the GitHub Release `v<VERSION>` with `compose.yaml`, `env.example` and the version's `CHANGELOG.md` section as its notes. Its registry steps log in with a docker config under `RUNNER_TEMP`, never one the runner shares.
- Merge a release pull request with a merge commit, so `dev`'s released head stays in `main`'s history and the next release's merge has `dev`'s tree.
- **A release that changes `compose.yaml` says so at the top of its `CHANGELOG.md` section,** with the step to fetch the new file, for example: "Download `compose.yaml` from this release over the one beside your `.env`, then run `docker compose up -d`." Pulling images never brings a compose change to an install.
- Actions are pinned by commit SHA with the version in a comment, and each workflow takes the least `permissions` it needs.

## Container and compose conventions

These apply to every image `compose.yaml` runs: `outrider`, `outrider-egress`, `outrider-tor` and the scanners.

- The seven images are `ghcr.io/0xntpower/outrider`, `ghcr.io/0xntpower/outrider-egress`, `ghcr.io/0xntpower/outrider-tor` and `ghcr.io/0xntpower/outrider-<scanner>` (`zap`, `nuclei`, `testssl`, `feroxbuster`). The eight containers have the same names, with `outrider-egress-tor` too, which runs the egress image in Tor mode, and the compose project is `outrider`. Every image in `compose.yaml` uses `${OUTRIDER_VERSION:-latest}`.
- Every container runs an image this repo builds. An upstream scanner image appears only as a `FROM` pinned by digest, and an upstream release file or source archive only fetched by `ADD --checksum`, with `outrider-runner` copied in from a Go build stage. katana's build stage also downloads the Go modules its source needs, which `go build` checks against the archive's `go.sum`, so one release tag names the whole tested set. Tor is the one package installed instead: `outrider-tor` takes it with apt from the Tor Project's repository at the exact version the `[tor]` table pins, and apt checks the repository against its signing key, which comes in by `ADD --checksum`.
- Dockerfiles are multi-stage, except the Tor image's, which builds nothing. They take base images pinned `tag@sha256`, and carry the OCI labels title, description, source, version, revision, licenses and url. `outrider` and `outrider-egress` are licensed `Apache-2.0`. `outrider-tor` replaces every label its Debian base image sets too, and is licensed `Apache-2.0 AND BSD-3-Clause`, for its entrypoint and configuration and for Tor. A scanner image replaces every label its upstream image sets, so each label is ours, takes `created` from `OUTRIDER_BUILD_TIME`, and gives as licenses an SPDX expression of what it ships: `Apache-2.0` for the runner `AND` the upstream's license, as in `Apache-2.0 AND GPL-2.0-only` for testssl.sh, or `Apache-2.0` alone where the upstream is Apache-2.0 too, as ZAP is. The Go binaries are static (CGO off), and `outrider`, `outrider-egress` and `outrider-feroxbuster` run on distroless static. amd64 only.
- Every container runs as uid and gid 65532, except `outrider-tor`, which runs as uid 65533 in group 65532, so Tor's state is its own and the server can still use its control socket. Every image creates each of its volume mount points with the owner and mode of every other image that mounts that volume, `65532:65532` for every volume but `tor-data` (`65533:65532`, mode 0700) and `tor-control` (`65533:65532`, mode 0750), because Docker gives an empty named volume the ownership and mode of the first image that mounts it. A bind mount keeps its host ownership instead, so the host directory behind `OUTRIDER_DATA` must be writable by uid 65532, which the README's install steps set up.
- Every compose service has `restart: unless-stopped`, the shared `x-logging` anchor, a healthcheck, `cap_drop: [ALL]` with only what its tool needs added back, `no-new-privileges:true`, a read-only root filesystem with tmpfs where the tool allows it, a memory limit with `memswap_limit` set, and a `stop_grace_period` where shutdown matters. A scanner service also has `init: true`, since the runner kills the tool's process group and nothing else reaps the children that outlive it.
- Only `outrider` publishes a port, `${OUTRIDER_BIND:-127.0.0.1}:${OUTRIDER_PORT:-8730}`, and it is alone on the `default` network. `outrider-egress`, `outrider-egress-tor` and the scanners share `scan`, which is `internal: true`, and egress alone joins `outbound`, its route out. The Tor egress's other network is `tor-link`, internal too, which it shares with `outrider-tor` alone. `tor-link` is pinned to `10.234.0.0/29`, outside Docker's default pools, with `outrider-tor` at `10.234.0.2` and `outrider-egress-tor` at `10.234.0.3`, since the Tor egress dials Tor's SOCKS port by address and Tor admits only the Tor egress's address. `outrider-tor` alone joins `tor-out`, its route to the Tor network. `outrider` shares no network with a scanner, an egress or Tor, so a scanner that a hostile site takes over has no path to its API.
- `outrider` reaches the others through named volumes alone, and the mounts are the access control. Each scanner's `job-<scanner>` is at `/jobs/<scanner>` in `outrider` and `/job` in that scanner, read-write in both. `scope` is at `/scope`, read-write in `outrider` and read-only in egress. `egress-log` is at `/log` in egress and read-only at `/egress-log` in `outrider`. The Tor egress has its own pair: `scope-tor` is at `/scope-tor`, read-write in `outrider`, and read-only at `/scope` in `outrider-egress-tor`, and `egress-tor-log` is at `/log` in the Tor egress and read-only at `/egress-tor-log` in `outrider`. `tor-control`, which holds Tor's control socket and its cookie, is at `/run/tor-control` in `outrider-tor` and `outrider` alone, and `tor-data`, Tor's state, at `/var/lib/tor` in `outrider-tor` alone. State lives in one bind-mounted directory, `${OUTRIDER_DATA:-./data}` at `/data`, which holds the SQLite database, the MCP confirmation key included.
- No service but `outrider` sets a time zone, locale or proxy variable (`TZ`, `LANG`, `LANGUAGE`, `HTTP_PROXY` and the like) in `compose.yaml`, or mounts `/etc/localtime` or `/etc/timezone`, so nothing of the host's zone or locale reaches a scanner or its browsers. The ZAP and nuclei images set `TZ=UTC` themselves, and their browsers keep one hardened configuration on both routes.
- Every service carries a `net.unraid.docker.icon` label that points at `assets/outrider-512.png` in the repo. Host-specific labels, such as Unraid's WebUI and shell labels, go in that host's override file, never in `compose.yaml`.

## Claude Code workspace

`.claude/settings.json` is shared project config: plugins, permissions and the edit hooks. Per-developer overrides, including turning off a project plugin, go in `.claude/settings.local.json`, which is gitignored. Never edit the shared file to change one person's setup.

### Plugins that ship with this repo

Declared in `.claude/settings.json`. Claude Code asks each engineer to install and trust them once. They are not installed silently.

| Plugin | Use it for |
|--------|-----------|
| repowise | Codebase queries: structure, symbols, history. Its index lives in `.repowise/`, per checkout and gitignored. It reports structure, not behavior, so read the source before you say what code does. |
| avoid-ai-writing | Every piece of text that leaves this repo. See below. |
| superpowers | Planning and systematic debugging. Specs land in `docs/superpowers/specs/`, plans in `docs/superpowers/plans/`. |
| github | Pull request and issue work, alongside the `gh` CLI. |
| gopls-lsp, typescript-lsp, pyright-lsp | Language servers for the Go, TypeScript and Python trees. |

**Run written text through avoid-ai-writing.** This covers anything a person outside the session reads: documentation under `docs/`, the README, `CHANGELOG.md` sections, pull request titles and bodies, issue text, commit messages and design docs. It does not cover code comments, log messages or error strings. Write the draft, then audit and rewrite it with the skill before handing it over.

Everything else in an engineer's `~/.claude` stays user scope. Keep the repo set lean: every enabled plugin costs context in every session.

### The edit hooks are best-effort

After each Edit or Write, `.claude/hooks/` runs goimports on a changed `.go` file under `src/server/`, `go vet ./...` from that file's directory, and `biome check --write` on a changed TypeScript, JavaScript, CSS or JSON file under `src/web/`. They shell out to the host's `goimports`, `go` and `npx`, which the host prerequisites do not include, and they swallow every error. On a machine without host Go or Node they do nothing and say nothing. The biome hook runs the `BIOME_VERSION` that `tool-versions.env` pins through `npx`, because `node_modules` lives in a volume the host cannot see. A clean edit is no evidence that formatting ran. `python make.py check <target>` is the authority.

### The humanize hook

The owner's Claude Code setup runs a humanize hook. It rejects a Write, an Edit or a Bash heredoc that writes a file when the new text holds a semicolon, a section sign or an em dash, and it refuses some words, naming the replacement. Cite a rule as `HRG 4.1`, and use periods and commas. Go and Python can do without semicolons, and TypeScript here uses biome's `"semicolons": "asNeeded"`. CSS, nginx and anything else that needs semicolons goes through a scratch Python script that carries `@SC@` for each semicolon, decodes it with `chr(59)` when it writes the file, and runs with `python -I`. Never reword code to get past the hook.

### Maintenance commands

| Command | Use it for |
|---------|-----------|
| `/go-upgrade` | Check for a newer stable Go release and move `GO_VERSION`, the Go image and `go.mod` to it. Go has no LTS line, so "the Go LTS" means the newest stable release. Stops and says so when the repo is current. |
| `/fix-dependabot-alerts` | Triage and clear the repo's open Dependabot alerts, including one with no patched release in its current major, which needs an upgrade rather than a bump. |
| `/scanner-upgrade` | Move each bundled scanner to its newest release that fits its channel rule, nuclei's templates with nuclei and feroxbuster's wordlists with feroxbuster, prove it against its contract tests, and ship the result as a release. Stops at its step 3 when nothing is newer. |

All three branch off `dev` in a worktree under `.claude/worktrees/`, run `python make.py check all` locally, and open a pull request into `dev`. None commits to `dev` directly. CI runs only on pull requests from `dev` into `main`, so a pull request into `dev` gets no CI run and the local gate is its check.

**npm runs inside the build container, never on the host.** npm resolves platform-specific packages, biome's native binary among them, so a tree installed on Windows or macOS breaks the Linux gate. `package.json` and `package-lock.json` change in the same commit.

### Working in parallel

Several Claude Code sessions on this repo are fine. Give each one its own git worktree under `.claude/worktrees/`, which is gitignored, so branches do not collide. The gate works in a linked worktree: `make.py` mounts git's shared directory into the container, each checkout gets its own `node_modules` volume, and `make.py pins` skips nested checkouts.

The sessions still share the host's Docker daemon:

- **Run one gate at a time.** Gates on one daemon share its caches and CPU. Start a long gate in the background and keep working.
- **`make.py images` tags by version alone.** Two worktrees that build the same `VERSION` overwrite one local tag, so a later `smoke` or `scanners test` can test the other worktree's build. Test stacks run as separate compose projects on networks of their own and do not collide.

### Auto-mode denials are a judgment to check, not a stop sign

Claude Code's auto-mode classifier sometimes denies an action the owner asked for. Its reason is a guess made from the transcript, and it is often wrong. A denial does not end the task:

- **Check the denial against what the owner said.** If they asked for that action, or for the outcome it serves, say so in one line and retry it citing their words.
- **Take the direct route first.** Run the CLI yourself (`gh`, `git`, `docker`) rather than driving a web console, and use the owner's existing sessions instead of asking them to sign in again or paste commands.
- **Never report the task as blocked after one denial.** Finish everything that does not depend on the denied step, then name the exact action, the classifier's reason, and what would clear it.
- **Never disguise an action to get it past the classifier.** Splitting it, renaming it or routing it through another tool to hide what it does is off limits.

---

## Coding and architecture standards

Read the applicable standard before writing or changing code. These are mandatory rule sets, not guidelines. Rules are cited by number, as in `HRG 4.1` or `HRW 6.8`.

| Scope | Standard | Path |
|-------|----------|------|
| Architecture | HRA v1.0 | `docs/standards/HRA_STANDARD.md` |
| Go | HRG v1.1 | `docs/standards/HRG_STANDARD.md` |
| Python | HRP v1.1 | `docs/standards/HRP_STANDARD.md` |
| Web UI (Solid) | HRW v1.0 | `docs/standards/HRW_STANDARD.md` |

### Key rules: architecture (HRA)

- **Subsystem-first packages (1.1):** `internal/<subsystem>/<concept>`, named in product vocabulary (`scan`, `site`), never mechanism-shaped (`handlers/`, `models/`). The package map is HRA Appendix A.
- **Mechanisms in `internal/platform/` (1.2):** db, logging, httpguard, safego and the like. A mechanism never imports a subsystem, and depguard enforces that.
- **Thin transport (1.3):** a handler decodes input, calls one domain API and encodes the result. No transactions, state transitions or pipelines in transport.
- **`/mcp` is a second transport (1.3, 5.1).** `internal/transport/mcp` (package `mcptransport`) serves the MCP tools behind the same guard as the API, and each tool calls the JSON API in process, so an agent gets what the dashboard gets, refusals included. It may import `site`, `scan` and `finding` for their view types, and no subsystem imports it. Every new API route gets an MCP tool, listed in `covered`, or a line in `excluded` with its reason, in `internal/transport/mcp/parity_test.go`, which fails on a route in neither.
- **`cmd/` is composition only (1.4).** Flag and env parsing, construction, wiring, lifecycle. No business decisions.
- **No `util`, `common`, `helpers`, `shared` or `misc` packages (1.6).** A helper belongs to the concept it serves or to `platform/`.
- **One lifecycle owner (2.1):** every state machine has one owning package with guarded transition methods, and only the owner writes its state.
- **Named phases, not comment markers (3.1):** a comment naming a phase becomes a function. Functions stay under about 80 lines (3.2).
- **No speculative generality (4.2).** Nothing generic is built ahead of the call sites it replaces.
- **Dependency direction (5.1):** `transport → subsystem → platform`, never the reverse. Cross-subsystem dependencies go through interfaces the consumer defines, wired in `cmd/` (5.2).
- **Move-only discipline (8.2):** move-only commits show no logic change under `git diff --color-moved=dimmed-zebra`. Behavior commits carry tests.

### Key rules: Go (HRG)

The rules most often broken. These are non-negotiable.

**Errors (HRG 4):**
- **Check every error (M).** No `_ =` without a comment saying why the error is safe to discard. errcheck with blank-identifier checking enforces this.
- **No silent swallowing (M).** Every error is returned (wrapped), handled with real recovery, or logged at WARN or above with context. `if err != nil { return }` that drops the error is banned. Never both log and return the same error.
- **Wrap with `%w` and context (M).** `fmt.Errorf("load scan %s: %w", id, err)`. Match with `errors.Is` or `errors.As`, never `==` or a comparison of `.Error()` strings.
- **Validate at the boundary, trust inside (M).** Every value entering the process is validated at the edge. Internal code trusts its types after that.

**Concurrency (HRG 6):**
- **Every goroutine has an owner and a stop condition (M).** No fire-and-forget `go f()`. Answer who waits for it and how it stops.
- **Every `go` is panic-guarded (M).** Route it through a helper with `defer recover()`.
- **`context.Context` is the first parameter (M)** of any function that does I/O, blocks or spawns work. Never store it in a struct field, never pass `nil`.
- **Every external call has a deadline (M).** `context.WithTimeout` on network, database, RPC and subprocess calls. A hung call is worse than a failed one. `defer cancel()` is mandatory, even on the success path.
- **No bare `time.Sleep`.** Wait on a context-aware timer, so the wait can be cancelled. forbidigo enforces this.

**State integrity (HRG 7):**
- **Guard every state transition (M).** `WHERE status = $expected`, never an unconditional `SET status = X WHERE id = Y`. Check `RowsAffected`.
- **Multi-step state changes are atomic (M).** One transaction, or the outbox pattern. Independent statements tear on a crash.
- **"Best-effort" never carries a state-critical write (M).** `_, _ = db.Exec(...)` on a state-critical write is banned.
- **Anything retried is idempotent (M).** A dedupe key with `ON CONFLICT DO NOTHING`, or a status guard.
- **Every non-terminal state has a guaranteed exit (M).** A timeout, a sweeper or a reconciler.

**Types (HRG 3):**
- **Type assertions use comma-ok (R).** `v, ok := x.(Foo)`. forcetypeassert bans the bare form. `//nolint:forcetypeassert // reason` only where a typed store guarantees the type.
- **`any` is a last resort (R).** Only at a dynamic boundary, narrowed at once.
- **Enums start at 1 (R).** Zero is reserved for "unset".

**Logging (HRG 10):**
- **Structured logging only (M).** `log/slog` with key-value pairs. No `fmt.Println` (forbidigo bans it), no interpolated log messages.
- **Context-aware log calls only (M).** `slog.InfoContext(ctx, ...)`, never `slog.Info(...)`. sloglint enforces this.
- **Never log secrets (M).** Redact on the type, with a `LogValue()` or `String()` that masks.
- **Carry a correlation ID through the context (R)** onto every log line.

**Documentation (HRG 1, 17):**
- **Every exported identifier has godoc starting with its name (M),** and the comment adds information beyond the signature.
- **State the concurrency contract (M)** on exported types: safe for concurrent use, not safe, or conditional.

**Resources (HRG 8):**
- **Acquire, then `defer` the release at once (M).** Files, connections, locks, response bodies, context cancels, transactions.
- **Close response bodies and check `rows.Err()` (M).** A scan that ends on a connection error looks like a clean, short result set.

**Performance (linters enforce these):**
- **Preallocate slices when the length is known (R).** `make([]T, 0, len(source))`. prealloc.
- **`strconv` over `fmt.Sprintf` for simple conversions (R).** `strconv.Itoa(n)`. perfsprint.
- **Combine sequential appends (R).** `s = append(s, a, b)`. gocritic `appendCombine`.

### Key rules: Python (HRP)

- **No `Any`** unless it cannot be avoided. Exhaust `TypedDict`, `Protocol`, `TypeVar`, unions and `overload` first. Every surviving `Any` gets an inline justification.
- **No `type: ignore`** without the specific error code and a reason comment.
- **No `except Exception`.** Name the exceptions the `try` block can raise.
- **No `cast()`.** Narrow with `isinstance`, or fix the types upstream.
- **No boilerplate docstrings.** "Args: x: The x" adds nothing.
- **Dataclasses and Pydantic models are `frozen=True` by default.** Unfreeze only with a comment saying why.
- **A `dict[str, Any]` at a known schema boundary becomes a `TypedDict`.**
- **Host-side code stays on the standard library and Python 3.11.** `make.py`, `cli.py` and everything they import before the re-exec run on the host's Python.

### Key rules: web UI (HRW, Solid TypeScript)

- **One SPA, in `src/web` (2.1):** Solid 2 with `@solidjs/web` as the DOM runtime, strict TypeScript, Vite, Tailwind CSS v4.
- **The element layer is generated, never hand-rolled (2.2, 2.3).** solid-ui parts on UI SDK primitives live in `src/web/src/components/primitives/`, generated with `solidui-cli`, and edits to them stay minimal with a comment (2.4). Application components in `src/web/src/components/ui/` compose them. A component library as a runtime dependency is banned.
- **Server state lives only in TanStack Solid Query (2.5, 6.12).** Query data is never copied into a signal or a store. Local UI state lives in signals and stores. Routing is `@solidjs/router`, icons are `@lucide/solid`.
- **Never destructure props (6.8).** Read `props.name` where it is used. Split and default with `omit` and `merge`.
- **Read a signal, store or prop where it is used (6.9).** A reactive value copied into a plain variable in a component body is stale from then on, which is Solid's form of a stale closure.
- **A derived value is a `createMemo` or a plain accessor (6.10),** never a signal an effect keeps in sync. A memo never writes a signal or a store.
- **`createEffect` is for side effects outside Solid's graph (6.11).** Never fetch in an effect.
- **Lists go through `<For>`, never `Array.map` in JSX (6.7).** A list of server records is keyed by the record's id.
- **Tokens come from `src/web/src/styles.css` (3.6 to 3.8, 4.2).** No colour value outside its two theme blocks and the `@theme inline` mapping, no `style` attribute, no `dark:` utility in application code, no Tailwind default type size, no radius off the ladder, no `tailwind.config` file. `src/web/src/style-guard.test.ts` fails on most of these.
- **Light and dark themes of equal completeness (4.1).** A dark theme that only partly overrides the light one does not count.
- **Four states for every view that loads data (7.1):** loading, empty, error and loaded, read from the query's own status, never from a loading flag kept by hand.
- **No `any`.** Use `unknown` and narrow. No `@ts-ignore` or `@ts-expect-error` without a reason.
- **Terse, factual UI copy in sentence case (10):** no exclamation marks, emoji or marketing language.
- **Outrider's own marks (1.2):** the UI follows HRW's palette, type and surfaces as written. Its marks are its own name, logo and icon, and no other product's name, wordmark or logo appears in the UI. Outside the UI the repo names what it needs to, the scanners it runs among them. The one name it never carries, in the product or the repo, is that of the company whose codebase the standards were adapted from.

---

## Before a change is done

No change is complete until every analyzer and test passes with zero issues. Fix every failure without asking whether to, and do not report a task as done until the checks pass.

| When | Run |
|------|-----|
| While writing code | `python make.py test <target>`, or `python make.py build <target>` to see that it compiles |
| Once the code settles | `python make.py lint <target>` |
| Before you report it done, push it, or hand it to a reviewer | `python make.py check all` |
| After the gate fails | only the phase and target that failed |

**The gate is a floor, not a substitute for thinking.** It proves the code compiles and the existing tests pass. It cannot tell you the change is right. Never write code aimed at turning the gate green. Reason about what you are building, trace the path you changed, and satisfy yourself it is correct. Then run the gate.

**A test that fails once may be a flake.** Rerun it before blaming your change. If it is a flake, fix the test's cause instead of rerunning until it passes.

**`-race` is mandatory on every Go test run.** The gate always applies it.

**New goroutine and timeout tests use `testing/synctest`.** Wrap a test that creates goroutines, timers or channels in `synctest.Test(t, func(t *testing.T) { ... })`, so `time.Sleep`, `time.After` and `time.NewTimer` run on a fake clock, and wait with `synctest.Wait()` instead of polling. Tests that touch real I/O stay outside synctest.

**A web UI change is done only after the owner has looked at it** in both themes, on the live or fake-API build (HRW 1.3, 11.6).

## Static analyzer rules: zero tolerance

- **Zero lint issues.** The tree is at zero golangci-lint findings and stays there.
- **No `//nolint` without a reason.** Every directive names the linter and says why the finding is a false positive or accepted: `//nolint:gosec // reason`. A bare `//nolint` is banned, and so is silencing a real finding.
- **No disabling linters in config.** Don't remove linters from `.golangci.yml`, add broad exclusions, or work around the analyzers some other way. A false positive on one line gets a targeted `//nolint:<linter> // reason` on that line.
- **Fix the root cause.** Never restructure code to confuse an analyzer while keeping the problem.
- **Suspect the lint cache when results look wrong.** golangci-lint caches by file hash in a named volume. Hundreds of findings that shouldn't exist usually mean a stale cache after a config change, and `python make.py clean` empties the cache volumes. Never add `//nolint` directives or exclusions to cover a cache artifact.
- **govulncheck must pass.** Zero known vulnerabilities in reachable code. A standard library advisory calls for a Go bump (`/go-upgrade`), a module advisory for a dependency bump (`/fix-dependabot-alerts`).
- **nilaway is a blocking step.** Any finding it reports fails `make.py check server`. Nothing filters its output.

### Python: zero tolerance

Python here is `make.py` and `tools/make/`, the `buildtools` target. `python make.py check buildtools` runs:

| Step | Tool | What it enforces |
|------|------|------------------|
| 1 | `mypy --strict` | Full type checking with no `Any` leakage (`tools/make/mypy.ini`) |
| 2 | pyright, strict mode | A second type checker, which catches generic and protocol bugs mypy misses (`tools/make/pyrightconfig.json`) |
| 3 | `ruff check` | The rule families in `tools/make/ruff.toml`, among them security (S), performance (PERF, FURB), logging format (G), datetime safety (DTZ) and error handling (TRY, EM) |
| 4 | `ruff format --check` | Formatting |
| 5 | pytest | `tools/make/tests/` |

- **No `# noqa` without naming the rule and saying why,** the same standard as `//nolint`.
- **No new ruff ignore in config without a reason comment beside it,** as each per-file ignore in `tools/make/ruff.toml` has. Prefer fixing the code, or justifying the one line.
- **Both type checkers must pass.** They check different things, and passing one does not excuse the other.

## What not to do

- Don't introduce features, abstractions or cleanup beyond what the task requires.
- Don't add error handling for scenarios that can't happen. Trust internal code and framework guarantees.
- Don't write comments explaining what code does. Write why, when it isn't obvious.
- Don't bulk-generate godoc or docstrings to hit compliance. Add them when you work in a file.
- Don't wrap function bodies in catch-all error handling as a safety blanket.
- Don't fabricate issue numbers in TODO comments.
- Don't replace one `type: ignore` or `//nolint` with another. Fix the underlying issue.
- Don't use `slog.Info()`. Use `slog.InfoContext(ctx, ...)`.
- Don't use a bare type assertion `x.(Type)`. Use comma-ok.
- Don't use `fmt.Sprintf` for a simple conversion. Use `strconv`.
- Don't grow a slice by append when its length is known. Preallocate.
- Don't run `go test` without `-race`.
- Don't run npm on the host.
- Don't put credits, co-author trailers or generated-by lines in commit messages or pull request bodies.

## Before the repo goes public

`0xntpower/Outrider` stays private until the owner calls a version released. Before it turns public:

- Remove the Beast runner (`github-runner-outrider`) and move `ci.yml` and `release.yml` to `runs-on: ubuntu-latest`. Drop `OUTRIDER_BUILD_CGROUP_PARENT` from both, since it exists for Beast's CI memory cap, and the runner label from `.github/actionlint.yaml`.
- Treat the fork guard in `ci.yml` as a convenience. It is not a security boundary on its own, because a fork's pull request can rewrite the workflow's `if`. The boundary is the repository setting for workflows from fork pull requests, together with removing the self-hosted runner.
- Make the GHCR packages public, so an install pulls without credentials. The icon URL in `compose.yaml` works once the repo itself is public.
- Turn on CodeQL, secret scanning and push protection.
- Drop `Bash(*)` from the permissions in the shared `.claude/settings.json`.
- Set `persist-credentials: false` on the release workflow's checkout. The guard keeps the checkout's credentials only to fetch dev's head and compare its tree with the merge's, so have it compare the two trees through the API instead.
- Remove what the standards still carry from the codebase they were adapted from: HRW Appendix A names its private reference panel, and HRA's motivating findings use that codebase's vocabulary.
- Remove or scrub `docs/superpowers`. The setup spec and plan name the company and a local path on the owner's machine.
