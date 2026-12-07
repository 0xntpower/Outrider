---
description: Move each bundled scanner to its newest release that fits its channel rule, prove it against its contract tests, and ship it as a release. Stops at step 3 when no scanner has a newer release, or scanners.toml has no entries.
---

# Scanner upgrade

Keep every scanner Outrider bundles on its newest supported release, proven
compatible, and ship that as a release. Only this command moves a pin in
`deploy/scanners/scanners.toml`, so a scanner never moves outside its contract
tests.

## What it relies on

- **`deploy/scanners/scanners.toml`**, one `[[scanner]]` table per scanner:
  `name`, `releases` (`"github:<owner>/<repo>"` or `"registry"`), `channel`
  and `version`, and the upstream build in one of two forms: `image` (the
  upstream image as `repo:tag`) and `digest`, or, for a scanner whose upstream
  image lags its releases, `release_file` (a GitHub release asset's name) and
  `release_file_sha256`. nuclei adds `templates_version` and
  `templates_sha256`, the nuclei-templates release baked into its image, and
  feroxbuster `wordlists_version`, `wordlist_safe_sha256` and
  `wordlist_attack_sha256`, the SecLists release and the two wordlists baked
  into its. A tool baked into a scanner's image is a `[[scanner.tool]]` table
  of that scanner's entry, with `name`, `releases`, `channel`, `version`,
  `source_tag` and `source_sha256`, as katana is of nuclei's. The image builds
  it from GitHub's source archive of `source_tag`, with
  `deploy/scanners/<scanner>/<tool>.patch` applied when there is one, as
  `katana.patch` is to katana. The comment at the top of the file defines each
  field. `make.py pins` holds each scanner's Dockerfile to its entry, and each
  tool's `ARG <NAME>_SOURCE_TAG` and `ARG <NAME>_SOURCE_SHA256` to its table.
- **The channel rule:** `lts` when the project publishes an LTS line, and then
  the newest release on that line. Otherwise `stable`: the newest stable
  release, never a pre-release, nightly or weekly build. Most scanners publish
  no LTS line, so for most of them the `stable` rule decides.
- **Per scanner, added along with it:** a parser unit-tested against recorded
  output fixtures, and a live contract test, `python make.py scanners test
  <name>`, that runs the scanner image through egress against a deliberately
  vulnerable target in a throwaway compose project and checks the normalized
  findings against expectations in `deploy/scanners/<name>/expect.toml`.
  While the manifest has no entries, `make.py scanners test` says no scanner
  is bundled, and this command stops at Step 3.

## Step 1: branch off the latest dev in a worktree

```bash
git fetch origin --prune
git worktree add -b chore/scanner-upgrade .claude/worktrees/scanners origin/dev
cd .claude/worktrees/scanners
```

Everything below runs inside that worktree.

## Step 2: look up each entry's newest release

List the entries:

```bash
python3 - <<'PY'
import tomllib
with open("deploy/scanners/scanners.toml", "rb") as f:
    scanners = tomllib.load(f).get("scanner", [])
for s in scanners:
    tools = s.pop("tool", [])
    print(*(f"{k}={v}" for k, v in s.items()))
    for t in tools:
        print("  tool", *(f"{k}={v}" for k, v in t.items()))
if not scanners:
    print("no scanner is bundled yet")
PY
```

If it prints `no scanner is bundled yet`, there is nothing to look up. Go to
Step 3.

For each entry, and each tool it lists, find the newest release that fits
its channel rule, from the upstream source its `releases` field names. Never
assume a version.

- **`github:<owner>/<repo>`:**

  ```bash
  gh api 'repos/<owner>/<repo>/releases?per_page=100' --paginate \
    --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name'
  ```

  Take the highest tag that is a plain version number. A tag that names a
  nightly, weekly or dated build is never a candidate, even when GitHub does
  not mark it a pre-release. For `lts`, take the highest release on the LTS
  line the project's own documentation names.
- **`registry`:** list the image's tags through its registry's API, for
  example on Docker Hub:

  ```bash
  curl -s 'https://hub.docker.com/v2/repositories/<namespace>/<repo>/tags?page_size=100'
  ```

  The same channel rule applies: a plain version tag, never `latest`,
  `nightly`, `weekly` or a dated tag.

## Step 3: stop when nothing is newer

If no entry or tool has a newer release, or the manifest has no entries,
report it with each scanner's and tool's pinned and newest version. Remove
the worktree and branch from the main checkout (`git worktree remove
.claude/worktrees/scanners`, then `git branch -D chore/scanner-upgrade`), and
stop.

## Step 4: read the upstream changelog

For each newer release, read the upstream changelog for every release from the
pinned version to the new one. Look for changes to CLI flags, output format
and API, since those are what the parser and the contract test depend on. For
a GitHub source:

```bash
gh release view <tag> --repo <owner>/<repo>
```

Note each change that touches how Outrider runs the scanner or reads its
output.

## Step 5: move the pin and prove it

For each scanner that moves:

1. Change `version` in its `scanners.toml` entry, and the tag in `image` when
   the version is part of it. For an entry with an `image`, resolve the new
   digest from the registry, never by hand:

   ```bash
   docker buildx imagetools inspect <repo>:<tag> --format '{{json .Manifest}}'
   ```

   Its `digest` field is the index digest. Put it in `digest`, and move every
   other file that names the old reference with it:

   ```bash
   grep -rn '<old digest>' deploy tools
   ```

   `deploy/scanners/<name>/Dockerfile` carries the reference as
   `ARG SCANNER_IMAGE=<image>@<digest>`, and `python make.py pins` fails until
   it matches the entry.

   nuclei's templates move with nuclei. Take the newest
   `projectdiscovery/nuclei-templates` release by the `stable` rule, as in
   Step 2, and put its tag in `templates_version`. Download the archive the
   nuclei Dockerfile fetches for that tag and put its SHA-256 in
   `templates_sha256`:

   ```bash
   curl -fsSL '<the archive URL in deploy/scanners/nuclei/Dockerfile, for the new tag>' | sha256sum
   ```

   Move the Dockerfile's `ARG TEMPLATES_VERSION` and `ARG TEMPLATES_SHA256`
   to the same two values. `python make.py pins` fails until they match.

   Then check the templates nuclei leaves out. They are listed by id in
   `src/server/internal/scanner/nuclei/nuclei.go`, in `offScopeTemplates`,
   `plainHTTPTemplates`, `digestAuthTemplates`, `sessionlessTemplates` and
   `logoutTemplates`. A release that renames or drops one, or changes what it
   sends, leaves an id in a list that keeps out nothing, or keeps out a
   template that is now safe. Unpack the new release and look up every id of
   the five lists in it:

   ```bash
   templates="$(mktemp -d)"
   curl -fsSL '<the archive URL in deploy/scanners/nuclei/Dockerfile, for the new tag>' \
     | tar -xz -C "$templates" --strip-components=1
   for id in <every id of the five lists>
   do
     grep -rlE "^id: *['\"]?$id['\"]? *$" "$templates" --include='*.yaml' || echo "$id: not in the release"
   done
   grep -rl 'digest-username' "$templates" --include='*.yaml'
   ```

   Then search the release for every template whose request path and query
   `job.LogoutPath` matches. It reads the pattern from `job.go`, so it always
   searches with the one the adapters use, and it reads every template, the
   `http` requests of `javascript/` templates included, which nuclei runs
   under `-pt http`. Run it from the repo root:

   ```bash
   python3 -I - "$templates" <<'EOF'
   import pathlib
   import re
   import sys

   go = pathlib.Path("src/server/internal/scanner/job/job.go").read_text(encoding="utf-8")
   logout = re.compile(re.search(r"LogoutPath = regexp\.MustCompile\(`([^`]*)`\)", go).group(1))
   request = re.compile(r"(?:\{\{[A-Za-z]+\}\}|^\s*(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+)([/?][^\s\"'`]*)", re.M)
   for path in sorted(pathlib.Path(sys.argv[1]).rglob("*.yaml")):
       text = path.read_text(encoding="utf-8", errors="replace")
       hits = sorted({m.group(1) for m in request.finditer(text) if logout.match(m.group(1))})
       if hits:
           print(re.search(r"(?m)^id:\s*(\S+)", text).group(1), path, hits[0])
   EOF
   ```

   It finds a path written in a request. A path built from a payload list
   or a variable shows only in the contract test, which fails a session job
   that requests one.

   Read each template the loop found against the comment beside its id and
   the comment on its list:

   - an `offScopeTemplates` one still sends a request to the port or the
     third-party host its comment names, and a `plainHTTPTemplates` one
     still reaches plain HTTP or port 80
   - a `digestAuthTemplates` one still sets `digest-username`, and the last
     command lists no template that sets it and is missing from the list
   - a `sessionlessTemplates` one still sends a raw request with no Host
     line, or a second request pipelined after the first one's body, so its
     request still goes without the session
   - a `logoutTemplates` one still requests a path and query
     `job.LogoutPath` matches, and the search lists no template that nuclei
     runs and that is missing from the list. A hit in a template with no
     `http` request, which `-pt http` never loads, needs no entry

   A template that only moved to another directory needs nothing, since the
   lists hold ids. When an id is not in the release, find what replaced it
   from the release's changelog or by the request the old template sent. A
   template that sends the same request under a new id takes the old one's
   place, with its comment updated. Remove the id when no template sends
   that request any more. A template that no longer does what put it on its
   list comes off the list, and a new one that does goes on, with a comment
   that says why, as the others have. Name every change to a list, and its
   reason, in the commit message.

   An entry with `release_file` in place of `image` and `digest`, as
   feroxbuster's, is built from a file of the GitHub release its `version`
   names. Read the SHA-256 GitHub records for that asset of the new release,
   whose tag may carry a `v` the version leaves out, then download the asset
   and check it hashes the same, so a changed record never goes in unchecked:

   ```bash
   gh api 'repos/<owner>/<repo>/releases/tags/<tag>' \
     --jq '.assets[] | select(.name == "<release_file>") | .digest'
   curl -fsSL 'https://github.com/<owner>/<repo>/releases/download/<tag>/<release_file>' | sha256sum
   ```

   If the release no longer has an asset of that name, stop and read its
   asset list: the build has moved, and the Dockerfile's unpacking with it.
   Put the SHA-256, without the `sha256:` GitHub writes before it, in
   `release_file_sha256`, and move the Dockerfile's
   `ARG SCANNER_VERSION` and `ARG RELEASE_FILE_SHA256` with `version` and it.

   feroxbuster's wordlists move with feroxbuster. Take the newest
   `danielmiessler/SecLists` release by the `stable` rule, as in Step 2, and
   put its tag in `wordlists_version`. Hash both files at that tag and put
   them in `wordlist_safe_sha256` and `wordlist_attack_sha256`:

   ```bash
   for f in common.txt raft-small-words.txt
   do
     curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/<tag>/Discovery/Web-Content/$f" | sha256sum
   done
   ```

   Move the Dockerfile's `ARG WORDLISTS_VERSION`, `ARG WORDLIST_SAFE_SHA256`
   and `ARG WORDLIST_ATTACK_SHA256` to the same three values.

   When ZAP moves, check what its step reads to tell a run that ended short
   (`short` in `src/server/internal/scanner/zap/short.go`): the `zap.log`
   lines ZAP's core `Scanner` and `HostProcess` write, as `scanEnded`,
   `scanStopped`, `hostEnded` and `ruleStopped` (in `zap.go`) match them,
   and the pscan add-on's `ExtensionPassiveScan2.getRecordsToScan()`, which
   the plan's script calls. Read both in the new release's source. A scan
   whose end no longer matches fails the contract test as timed out, but a
   host or rule line in a new shape only hides an active scan cut at its
   limit or a rule it stopped, which no contract job reaches.

   A tool moves as a scanner does, whenever it has a newer release, whether
   or not its scanner moves. Take its newest release by its own channel rule,
   as in Step 2, and change `version` and `source_tag` in its
   `[[scanner.tool]]` table. Hash GitHub's source archive of the new tag:

   ```bash
   curl -fsSL 'https://github.com/<owner>/<repo>/archive/refs/tags/<tag>.tar.gz' | sha256sum
   ```

   Put it in `source_sha256`, and move the scanner's Dockerfile's
   `ARG <NAME>_SOURCE_TAG` and `ARG <NAME>_SOURCE_SHA256`, katana's
   `ARG KATANA_SOURCE_TAG` and `ARG KATANA_SOURCE_SHA256`, to the same two
   values. `python make.py pins` fails until they match. The build uses the Go
   image `tool-versions.env` pins, so a tool whose `go.mod` asks for a newer Go
   needs `/go-upgrade` first. Read the tool's changelog as in Step 4, and check
   the flags its scanner's adapter passes it against the new release's `-h`.
   A tool that moves alone still runs its scanner's contract test below.

   A tool with a patch beside its scanner's Dockerfile, `katana.patch`, needs
   two more checks. Its header names each change and why:

   - **Does the release carry the fix?** Read the patched functions in the
     new release's source. When upstream bounds a call the patch bounds,
     with a deadline of its own or the same one, drop that hunk's deadline,
     but keep its `browser.OutriderDeadline` report where upstream's
     deadline fires, behind the same `browser.OwnDeadline` check, so the
     crawl's own duration ending reports nothing: the katana step's `Short`
     reads those reports from the job's work directory, and a crawl that
     gives up on a page without one reads as whole. Delete the patch, its `COPY` and its `git apply` only
     once upstream reports each of them in a way the adapter reads. The
     contract test below must then still pass five times in a row at Attack,
     since the stall the patch fixed showed in about one run of three.
   - **Otherwise, re-apply it.** Unpack the new archive, run
     `git apply --check <tool>.patch` in it, and when a hunk no longer applies,
     make the same change by hand in the new source and write the patch again
     with `git diff`, keeping its header. The image build fails on a patch
     that does not apply, so a stale one never ships.

2. Rebuild the images:

   ```bash
   python make.py images --version "$(cat VERSION)"
   ```

3. Run the parser's fixture tests and the live contract test:

   ```bash
   python make.py test all
   python make.py scanners test <name>
   ```

4. Fix any breakage at its root: a changed flag, a new output field, a renamed
   finding. Re-record the fixtures from the new version, and explain every
   change to an expectation in the commit message. An expectation never
   changes only to make a test pass.

## Step 6: run the full gate

```bash
python make.py check all
```

## Step 7: raise VERSION and write the release notes

Raise `VERSION`: the patch when users would see no change in behavior, the
minor when they would. Add its `## X.Y.Z` section to `CHANGELOG.md`, listing
each scanner's and each tool's old and new version, katana's among them. If
`compose.yaml` changed, the section says so first, with the step to fetch the
new file. Then:

```bash
python make.py release-check
```

## Step 8: merge into dev, then release

1. Commit, push the branch and open a pull request into `dev`. Write its body
   with the `avoid-ai-writing` skill. No self-credits, co-author trailers or
   generated-by lines in the commit or the body.

   ```bash
   git push -u origin chore/scanner-upgrade
   gh pr create --repo 0xntpower/Outrider --base dev --title '<subject>' --body-file <path>
   ```

   CI does not run on pull requests into `dev`, so the gate in Step 6 covers
   this one. Just before merging, fetch and confirm the branch is not behind
   `dev`. If it is, merge `dev` in and run Step 6 again. Then merge:

   ```bash
   gh pr merge <number> --repo 0xntpower/Outrider --merge --delete-branch
   ```

2. Run the check in Step 9. Then open the release pull request from `dev`
   into `main` and wait for CI, which runs `make.py check all` and
   `make.py release-check` on it:

   ```bash
   gh pr create --repo 0xntpower/Outrider --base main --head dev --title 'Release <version>' --body-file <path>
   gh pr checks <number> --repo 0xntpower/Outrider --watch
   ```

   Once CI passes, merge with a merge commit, so `dev`'s released head stays
   in `main`'s history and the next release's merge has `dev`'s tree:

   ```bash
   gh pr merge <number> --repo 0xntpower/Outrider --merge
   ```

3. Watch the release workflow until the images and the GitHub Release exist:

   ```bash
   gh run list --repo 0xntpower/Outrider --workflow release.yml --branch main --limit 1
   gh run watch <run-id> --repo 0xntpower/Outrider --exit-status
   gh release view v<version> --repo 0xntpower/Outrider
   ```

   The workflow pushes images only after smoke passed, so a green run means
   `<version>` and `latest` are on GHCR.

## Step 9: stop for other unreleased work on dev

Before the release pull request, list what `dev` holds beyond `main`:

```bash
git fetch origin
git log --oneline origin/main..origin/dev
```

If anything there is not this scanner upgrade, stop before the release pull
request and ask the owner, because that work would ship with it.

Report the versions moved, the gate and contract test results and the release
URL, or where you stopped and why.

$ARGUMENTS
