---
description: Check whether a newer stable Go release exists and, when the repo is behind, move the toolchain to it on a branch and open a pull request into dev.
---

# Go toolchain upgrade

Move `GO_VERSION` and everything derived from it to the current stable Go
release. Stop early and say so when the repo is already current. Do not start
this from `dev` and do not commit to `dev`.

## Step 0: branch first

Work on a branch off the latest `dev`, in a worktree of its own:

```bash
git fetch origin --prune
git worktree add -b chore/go-toolchain-bump .claude/worktrees/go-bump origin/dev
cd .claude/worktrees/go-bump
```

Everything below runs inside that worktree.

## Step 1: find the current stable release

**Go has no LTS line.** A request for "the Go LTS" means the newest stable
release. Never assume a version number. Look it up:

```bash
curl -s 'https://go.dev/dl/?mode=json' | python3 -c "
import json, sys
print(next(r['version'] for r in json.load(sys.stdin) if r['stable']))
"
```

That prints something like `go1.27.4`. Drop the `go` prefix for the manifest.

## Step 2: compare against the pin

`tools/make/tool-versions.env` holds `GO_VERSION` and is the single source of
truth:

```bash
grep -E '^(GO_VERSION|GO_IMAGE)=' tools/make/tool-versions.env
```

If `GO_VERSION` already matches, stop. Report the version, say the repo is
current, and from the main checkout remove what Step 0 made
(`git worktree remove .claude/worktrees/go-bump`, then
`git branch -D chore/go-toolchain-bump`). Do not invent work.

Otherwise note whether the patch or the minor moved. Both change the same
files. A minor bump can also break a gate tool built from source (Step 4), and
it makes the stated versions in Step 5 stale.

## Step 3: move the version, the image and go.mod

Three things follow `GO_VERSION`:

| What | Where |
|------|-------|
| `GO_VERSION=<new>` | `tools/make/tool-versions.env` |
| `GO_IMAGE`, `golang:<new>-bookworm@sha256:<digest>` | the manifest, and the `ARG GO_IMAGE=` line in `deploy/build/Dockerfile` and `deploy/outrider/Dockerfile` |
| `go <new>` | `src/server/go.mod`, its only line besides `module` |

1. Change `GO_VERSION` in the manifest. From here `make.py pins` fails until
   the `GO_IMAGE` tag starts with `golang:<new>-` and `go.mod` says `go <new>`.
2. Change the tag in the `GO_IMAGE` reference wherever it appears, and leave
   the old digest in place for now. Keep the `-bookworm` suffix: moving to
   another Debian release is a separate change.

   ```bash
   grep -rl 'golang:<old>-bookworm@' tools/make deploy \
     | xargs sed -i 's/golang:<old>-bookworm@/golang:<new>-bookworm@/'
   ```

   Move every copy in one go. `pin-images` in the next step rewrites the
   manifest's reference wherever it stands, so a Dockerfile left on the old
   tag keeps its old digest and `pins` names it.
3. Resolve the new tag's digest and rewrite every copy of the reference:

   ```bash
   python make.py pin-images GO_IMAGE
   ```

   `pin-images` asks the registry for the digest the tag names today and
   replaces the whole reference wherever it stands, so the manifest and both
   Dockerfiles move together. Never write a digest by hand.
4. Let `make.py pins` name what still drifts:

   ```bash
   python make.py pins
   ```

   It names `src/server/go.mod`, and any copy of the `GO_IMAGE` reference the
   tag move missed. Set the `go` line to the new version, fix what else it
   names, and run `pins` again until it passes. Do not add a `toolchain` line, since Go treats
   one equal to the `go` line as redundant. Change no other pin.

Expect `make.py` to rebuild `outrider-build:local` after these edits, more than
once, because the manifest and the build image's `FROM` changed. Each rebuild
takes several minutes. It is not a failure, so let it finish.

## Step 4: confirm the reason for the bump

A Go bump is usually driven by standard library advisories that govulncheck
reports against the old toolchain. Check that rather than assume it. On `dev`,
before the bump, `python make.py check server` fails at govulncheck and names
each advisory with the version that fixes it. After the bump, run the full
gate:

```bash
python make.py check all
```

Every advisory the new version fixes must be gone. If one survives, it belongs
to a module, not the standard library, so hand it to `/fix-dependabot-alerts`
instead of widening this change.

On a minor bump, a gate tool built from source can fail on the new Go, most
often golangci-lint or nilaway. Move that tool's version in
`tool-versions.env` on this branch, fix what the new version reports, and say
so in the pull request.

`-race` is mandatory and the gate applies it. Do not report success on a
partial run.

## Step 5: update the stated versions, only when the minor moved

A patch bump changes nothing here, so skip this step and say you skipped it.
When the minor moved, find where the repo states the Go minor:

```bash
grep -rn 'Go 1\.[0-9]' README.md docs/ --include='*.md' | grep -v '^docs/superpowers/'
```

Leave two kinds alone:

- **Dated records:** anything under `docs/superpowers/`. Specs and plans
  describe the repo as it stood when they were written.
- **Language-feature floors:** HRG's "Assumes Go 1.22+" and the like name the
  release that introduced a feature, not the pinned toolchain. Changing them
  makes them false.

## Step 6: commit and open the pull request

Commit the toolchain change on its own, with a subject about what moved.

**Never put self-credits, co-author trailers or generated-by lines in the
commit message or the pull request body.**

CI runs only on pull requests from `dev` into `main`, so this pull request into
`dev` gets no CI run. The `python make.py check all` from Step 4 is its gate.
Run it again if anything changed since.

Write the pull request body with the `avoid-ai-writing` skill. Draft it, audit
it with the skill, then post the rewrite. State the version moved from and to,
the advisories it clears, and any gate tool it had to move.

```bash
git push -u origin chore/go-toolchain-bump
gh pr create --repo 0xntpower/Outrider --base dev --title '<subject>' --body-file <path>
```

Report the pull request URL, the gate result and anything you skipped.

$ARGUMENTS
