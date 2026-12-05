---
description: Enumerate the repo's open Dependabot alerts, triage each one, resolve them on a branch, and open a pull request into dev.
---

# Resolve Dependabot alerts

Clear the open Dependabot alerts on `0xntpower/Outrider`. Triage the whole set
before you change anything, because one bump often closes several alerts and
one alert sometimes needs a major upgrade. Do not start this from `dev` and do
not commit to `dev`.

The ecosystems are the ones `.github/dependabot.yml` lists: `gomod`
(`src/server`), `npm` (`src/web`) and `github-actions` (`.github/workflows`).
Dockerfiles and base images are not Dependabot's. They move through
`tools/make/tool-versions.env` and `make.py pin-images`, and scanners through
`/scanner-upgrade`.

## Step 0: branch first

```bash
git fetch origin --prune
git worktree add -b chore/dependabot-alerts .claude/worktrees/deps origin/dev
cd .claude/worktrees/deps
```

Everything below runs inside that worktree.

## Step 1: enumerate before touching anything

```bash
gh api 'repos/0xntpower/Outrider/dependabot/alerts?state=open&per_page=100' --paginate \
  --jq '.[] | "#\(.number) \(.security_advisory.severity) \(.dependency.package.ecosystem) \(.dependency.package.name)@\(.security_vulnerability.vulnerable_version_range) -> fixed \(.security_vulnerability.first_patched_version.identifier // "NONE") | \(.dependency.manifest_path) | \(.security_advisory.summary)"'
```

If the API answers that Dependabot alerts are disabled for the repository,
report that and stop. Turning them on is a repository setting, and the owner's
call.

Read the whole list first. Two fields decide the work:

- **`fixed NONE`** means no patched release exists in the affected major. That
  alert needs a major upgrade or a replacement package, not a version bump. It
  is the only kind that needs more than a bump, so find it up front.
- **Repeated package names** are one job. Five alerts against one package close
  together on a single bump.

Then check Dependabot's own weekly pull requests, which may already carry the
fix:

```bash
gh pr list --repo 0xntpower/Outrider --author 'app/dependabot' --state open
```

If one already moves a flagged package far enough, say so in the report
instead of duplicating it. Like every pull request into `dev`, it gets no CI
run, so it needs `python make.py check all` on its branch before it merges.

## Step 2: find out what is installed, and why

Never guess whether a package is a direct dependency. For npm, the lockfile
answers both questions:

```bash
cd src/web
python3 - <<'PY'
import json
names = {"undici", "postcss", "nanoid"}   # the flagged names
with open("package-lock.json", encoding="utf-8") as f:
    lock = json.load(f)
for key, pkg in sorted(lock["packages"].items()):
    if key.rpartition("node_modules/")[2] in names:
        print(f"{key:<60} {pkg.get('version')}")
for key, pkg in sorted(lock["packages"].items()):
    for dep, wanted in (pkg.get("dependencies") or {}).items():
        if dep in names:
            print(f"{key or '(root)'} requires {dep}@{wanted}")
PY
```

That shows which package pulls the vulnerable one in and what range it
accepts, which decides the fix:

| Situation | Fix |
|-----------|-----|
| Transitive, and the patched version fits the parent's range | `npm update <pkg>`, no `package.json` change |
| Transitive, and the parent's range excludes it | Bump the parent to a release that accepts the fix. If none exists, an `overrides` entry in `package.json`, explained in the pull request |
| Direct | `npm install <pkg>@<patched version>`. `src/web/.npmrc` sets `save-exact=true`, so every direct dependency is an exact pin and `npm update` never moves one |
| `@biomejs/biome` | `BIOME_VERSION` in `tool-versions.env`, then whatever `python make.py pins` names. Dependabot skips biome |
| `fixed NONE` | Step 4 |

For a Go module, ask the module graph, inside the build container (Step 3):

```bash
go mod why -m <module>
go mod graph | grep '<module>@'
```

## Step 3: run npm and go inside the build container, never on the host

npm resolves platform-specific packages, biome's native binary among them, and
a tree installed on Windows or macOS breaks the Linux gate. The container also
pins Node, npm and Go to the versions the gate uses, and a different npm
writes a different lockfile.

Run any `make.py` command first, such as `python make.py pins`, so
`outrider-build:local` exists and matches the manifest. Then, from the worktree
root:

```bash
docker run --rm \
  -v "$(pwd):/workspace" \
  -v outrider-npm-scratch:/workspace/src/web/node_modules \
  -w /workspace/src/web outrider-build:local \
  bash -c "node --version && npm --version && npm update <pkgs> --no-audit --no-fund"
docker volume rm outrider-npm-scratch
```

The scratch volume keeps the install off the host and away from the gate's own
`node_modules` volume. Print `node --version` and `npm --version` in the same
command and report them, so the record shows the gate's toolchain resolved the
tree.

- **Windows, Git Bash:** put `MSYS_NO_PATHCONV=1` before `docker` and use
  `$(pwd -W)`, or Git Bash rewrites the container side of each mount and it
  lands somewhere else.
- **Linux host:** the container runs as root, so give `package.json` and
  `package-lock.json` back to your user afterwards.

The gate runs `npm ci`, so `package.json` and `package-lock.json` must stay
consistent, and they change in the same commit. The web gate stamps its
install with a hash of both files, so the next gate run reinstalls. That is
expected.

**A Go module alert** is `go get <module>@<version>` and `go mod tidy` in
`src/server`, in the same container:

```bash
docker run --rm -v "$(pwd):/workspace" -w /workspace/src/server outrider-build:local \
  bash -c "go version && go get <module>@<version> && go mod tidy"
```

`go.mod` carries only the `go` line besides its requirements. If `go get`
wants to raise that line or add a `toolchain` line, the fix needs a newer Go
than `GO_VERSION`: run `/go-upgrade` first. An alert against the Go standard
library is a toolchain pin, not a dependency, so it belongs to `/go-upgrade`
too.

**A GitHub Actions alert:** workflows pin each action by commit SHA with the
version in a comment. Look up the patched release's commit and change both:

```bash
gh api repos/<owner>/<action>/commits/<tag> --jq .sha
```

```yaml
uses: <owner>/<action>@<sha> # <tag>
```

## Step 4: handle a `fixed NONE` alert properly

There is no patch to take, so decide between a major upgrade and a
replacement. Do the reading before the install.

A major upgrade of anything HRW section 2 names as the stack (Solid,
`@solidjs/web`, the router, Tailwind, solid-ui and UI SDK, TanStack Solid
Query, Lucide, Vite) changes the standard. That is the owner's decision. Stop
and ask before doing it.

1. **Size the blast radius.** List every symbol the code imports from the
   package. That is the real surface, and it is usually far smaller than the
   package.

   ```bash
   python3 - <<'PY'
   import pathlib, re
   pkg = "<pkg>"
   pat = re.compile(r"""import\s+(?:type\s+)?\{([^}]*)\}\s+from\s+["']""" + re.escape(pkg) + r"""["']""")
   syms = set()
   for p in pathlib.Path("src/web/src").rglob("*"):
       if p.suffix in {".ts", ".tsx"}:
           for m in pat.finditer(p.read_text(encoding="utf-8")):
               syms.update(s.strip() for s in m.group(1).split(",") if s.strip())
   print("\n".join(sorted(syms)))
   PY
   ```

   Use python3 rather than `grep -P`. Git Bash on Windows rejects `-P` outside
   a UTF-8 locale, and Python is already a host prerequisite here.

2. **Read the upstream migration notes,** through the `context7` MCP tools when
   you have them, or the project's release notes. Confirm the minimum peer
   versions the new major needs, and that every symbol from step 1 still
   exists. Do not rely on memory for a major version.

3. **Prefer the upstream target over a compatibility shim.** When a package
   has been folded into another one, move to the real package rather than the
   re-export wrapper, which is usually scheduled for removal.

4. **Rewrite the import sites,** then let the gate prove it:

   ```bash
   python make.py check web
   ```

   `tsc --noEmit` is the step that matters here. It fails on any export the new
   major dropped, which is the risk a major upgrade carries.

## Step 5: verify every alert is covered

Read the resolved versions back out of `package-lock.json` and `go.mod`, and
compare each with the `first_patched_version` from Step 1. Do this per alert.
A package that moved is no proof that it moved far enough.

Then run the full gate:

```bash
python make.py check all
```

CI runs only on pull requests from `dev` into `main`, so the pull request this
command opens into `dev` gets no CI run. This local gate is its check.

Do not close or dismiss alerts by hand. Dependabot closes them once the fix
lands on `dev`, the default branch.

## Step 6: update the stated versions

A major upgrade usually makes a written version stale. Check the README and
the stack HRW section 2 names, after the owner agreed to the upgrade (Step 4).
Leave `docs/superpowers/` alone. Specs and plans are dated records, kept as
they were written.

## Step 7: commit and open the pull request

Separate the mechanical bumps from any major upgrade, so the risky part can be
reviewed on its own.

**Never put self-credits, co-author trailers or generated-by lines in the
commit message or the pull request body.**

Write the pull request body with the `avoid-ai-writing` skill. Draft it, audit
it with the skill, then post the rewrite. List the alert numbers it closes,
name the resolved version for each package, and call out any major upgrade
with what you checked to convince yourself it was safe.

```bash
git push -u origin chore/dependabot-alerts
gh pr create --repo 0xntpower/Outrider --base dev --title '<subject>' --body-file <path>
```

Report the pull request URL, the gate result, and any alert you could not
close and why.

$ARGUMENTS
