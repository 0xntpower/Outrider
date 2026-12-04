# Outrider scanning: design

Date: 2026-12-02. Status: draft, waiting for the owner's approval.
Builds on `2026-12-01-repo-setup-design.md`, whose container, compose, release and gate rules
all still hold.

## Intent

Outrider's owner wants to check the security of websites that are live on the internet: their
own, and sites of friends and colleagues who gave permission. Outrider runs several scanners
against a site as one scan, merges what they find into one list, and lets the owner work through
it and export it.

The owner reads the results. Nobody else uses the instance. The sites are production sites, some
belonging to other people, so a scan must never touch anything the owner did not name, and must
never do more to a site than the owner chose for that scan.

## Goals

- Sites: the owner saves a site as a name plus one or more start URLs. The hosts of those URLs
  are the site's scope.
- Scans, started by hand only, at one of two levels:
  - **Safe** (the default): ZAP's crawl and passive checks, the nuclei templates upstream does
    not tag intrusive, dos or fuzz (known CVEs and exposed files among them), and the TLS
    configuration. The tags are upstream's, so Safe is only as gentle as they are.
  - **Attack**: everything in Safe, plus active attack payloads (injection, XSS and the like).
    Submits forms with payloads, so it can send junk mail and create junk records. Chosen per
    scan, never the default.
- An optional session per scan: the owner pastes one or more request headers (a `Cookie` or an
  `Authorization` header) taken from their own logged-in browser. Every scanner sends them, and
  Outrider forgets them when the scan ends.
- Scope enforced by Outrider, not trusted to the scanners: a scan reaches only its site's hosts,
  and never a private, loopback, link-local or otherwise non-public address, whatever a scanner
  tries.
- Findings: one list per scan, sorted by severity, with repeats of one issue across many URLs
  collapsed into one finding with its locations. The owner can dismiss a finding as a false
  positive, and the dismissal sticks for that site in later scans. Each scan shows what is new
  and what is fixed since the site's previous scan at the same level.
- Export: one self-contained HTML file per scan, which the browser prints to PDF.
- Three bundled scanners: ZAP, nuclei and testssl.sh.

## Non-goals

- Scheduled or recurring scans, and notifications (owner's decision: scans start by hand only).
- Stored credentials and automated logins. The pasted session covers logged-in pages.
- Other users, roles or accounts. The instance stays owner-only, as the setup spec requires.
- Subdomain or asset discovery. The owner names the hosts.
- Merging one issue reported by two different scanners into one finding.
- ZAP's AJAX spider (it needs a browser in the image) and nuclei's non-HTTP templates (they
  cannot go through an HTTP proxy).
- The banner that tells the owner the stack's `compose.yaml` is older than the newest release's.
  It needs Outrider itself to reach GitHub, and nothing else here does.

## Anti-goals

- A request that leaves Beast for a host the owner did not name, or for a private address.
- Attack payloads against a site in a scan the owner did not mark as an attack scan.
- A pasted session that outlives its scan: in the database, a log line, an export, or a file left
  on a volume.
- A report that looks clean because a scanner failed or timed out. Every view and every export
  says which scanners ran, at which level, and which failed.
- A scanner that can reach Outrider's own API. A scanner parses hostile content from targets, so
  a compromised scanner must not be able to start scans or widen a scope.

## Decisions the owner made

| Question | Decision |
|----------|----------|
| Targets | Live public sites, the owner's own and others' with permission |
| How hard a scan hits | Safe by default, attacks only when chosen for that scan |
| Who reads the results | Only the owner, inside Outrider, with an export |
| Logged-in pages | A session the owner pastes for one scan, never stored |
| When scans run | Only when the owner starts one |
| Scope enforcement | A proxy that is the scanners' only way out (approach 1 below) |

## Approaches

The scanners need outbound internet access. The choice was how to hold them to the named hosts.

1. **A proxy as the only way out (picked).** Scanners sit on a network with no route out. Their
   only exit is `outrider-egress`, a proxy of ours that admits a connection only to a host in the
   current scan's scope, and only after it has resolved the host and checked that every address is
   public. Redirects, links to other domains and DNS records pointing at a LAN all fail closed.
   Costs one more container, every scanner must work through an HTTP proxy, and nuclei's
   out-of-band checks need an explicit allowance.
2. **Each scanner keeps itself in scope.** Scanners reach the internet directly, configured with
   their own scope settings. One fewer container, but scope is only as good as the weakest tool's
   settings, and nothing stops a redirect or a DNS record from sending a scan to the owner's LAN.
3. **ZAP as the hub.** The other scanners send their traffic through ZAP and its scope rules.
   Dropped: ZAP's scope rules are not a security boundary, private addresses stay reachable, and
   ZAP becomes the bottleneck of every scan.

The owner picked 1, because Outrider scans other people's sites and scope has to be enforced, not
trusted.

## Design

### Containers and networks

| Service | Image | Networks | Role |
|---------|-------|----------|------|
| `outrider` | `ghcr.io/0xntpower/outrider` | `default` | UI, API, database, scan lifecycle. Publishes the port, as today |
| `outrider-egress` | `ghcr.io/0xntpower/outrider-egress` | `scan`, `outbound` | The proxy. The only container with a route out for scanners |
| `outrider-zap` | `ghcr.io/0xntpower/outrider-zap` | `scan` | ZAP plus our runner |
| `outrider-nuclei` | `ghcr.io/0xntpower/outrider-nuclei` | `scan` | nuclei plus our runner |
| `outrider-testssl` | `ghcr.io/0xntpower/outrider-testssl` | `scan` | testssl.sh plus our runner |

- `scan` is `internal: true`: no route out and no published ports. `outbound` is a plain bridge
  that only `outrider-egress` joins.
- `outrider` shares no network with any scanner or with `outrider-egress`. It talks to them only
  through volumes (next section). This is what keeps a compromised scanner away from Outrider's
  API: there is no network path to it. On Beast, the owner gate keeps reaching `outrider` over
  `default`, unchanged.
- Each scanner container runs our runner, a small Go program that idles until a job arrives and
  then starts the scanner as a child process. The JVM, nuclei and testssl.sh run only during a
  job, so idle containers cost little memory.
- New Go binaries in the existing module: `cmd/outrider-egress` and `cmd/outrider-runner`. Each
  scanner image is the upstream image pinned by digest (`deploy/scanners/scanners.toml`), plus
  the runner binary copied in from a build stage. `outrider-egress` is a static binary on the same
  minimal runtime image as `outrider`.
- Every container runs as uid 65532, so the shared volumes need no permission juggling. Scanner
  images whose upstream user differs get a writable home for the tool (ZAP's `-dir`, for one).
- Every service follows the setup spec's container rules (restart, logging anchor, healthcheck,
  dropped capabilities, no-new-privileges, read-only root where the tool allows it, memory limit
  with `memswap_limit`).

### How Outrider and the scanners exchange work

Named volumes carry all traffic between `outrider` and the rest, and the mounts are the access
control:

| Volume | Mounted in | Holds |
|--------|-----------|-------|
| `outrider-job-zap`, `-nuclei`, `-testssl` | `outrider` (rw) and that one scanner (rw) | One job directory at a time |
| `outrider-scope` | `outrider` (rw), `outrider-egress` (ro) | `scope.json`, the current scan's scope |
| `outrider-egress-log` | `outrider-egress` (rw), `outrider` (ro) | Per scan, the destinations egress refused or could not reach |

A scanner cannot read or change another scanner's job, the scope, or the database.

The job contract, one directory per job, every file written to a temporary name and renamed into
place so a reader never sees half a file:

- `job.json`, written by `outrider`: job id, scan id, level, the start URLs, the session headers
  if any, the proxy address, the job's deadline, and rate settings.
- `status.json`, rewritten by the runner every few seconds: state (`running`, `completed`,
  `failed`, `cancelled`), a short phase text such as "spidering" or "active scan 40%", the
  scanner's own version, and an error text on failure.
- `findings.json`, written once by the runner at the end: the normalized findings (see Findings).
  It is written on cancel and timeout too, with what the scanner had found by then.
- `cancel`, written by `outrider` to stop a job. The runner stops the scanner, gracefully where
  the tool allows it so the tool can still report, collects what it found, and reports
  `cancelled`.

The runner deletes `job.json`, and with it the session, when the job ends. `outrider` deletes the
whole job directory once it has stored the results. On start, `outrider` clears every job directory and the scope file, and a runner that
starts and finds a job without a final status writes `failed` ("runner restarted").

Polling once a second is enough on both sides, and works the same on every Docker host, Docker
Desktop included.

The contract lives in one package that both the server and the runner import, so the two sides
cannot drift. It is versioned by the release tag like everything else: one release names the
whole tested set.

### The egress proxy

`outrider-egress` is an HTTP forward proxy on the `scan` network. It handles `CONNECT` (HTTPS,
tunnelled without breaking TLS) and plain HTTP requests in absolute form.

For each new connection it:

1. Reads `scope.json` (cached until the file changes). No file means deny everything. That is the
   resting state between scans.
2. Checks the requested host against the scope's hosts, exactly, and the port against 80, 443 and
   any port a start URL names.
3. Resolves the host and refuses if any address is not public: private ranges, loopback,
   link-local, CGNAT (`100.64.0.0/10`, which covers Tailscale), unique-local and other reserved
   IPv4 and IPv6 ranges, multicast and unspecified addresses.
4. Connects to the address it checked, never re-resolving, so a second DNS answer cannot swap in
   a private address.
5. Logs the decision (allowed or refused, host, port, reason) as a JSON log line, and appends each
   refused destination to the scan's file on `outrider-egress-log`. A start URL's host and port it
   cannot connect to goes into the same file with the reason `unreachable`, so a site that is down cuts
   the scan's coverage short instead of reading as clean.

In attack scans only, the scope also admits the public servers nuclei's out-of-band checks use
(ProjectDiscovery's interactsh hosts), so blind injection and SSRF checks work. Safe scans run
nuclei with out-of-band checks off.

The scan page shows the refused and unreachable destinations, grouped by host, so the owner sees
when a site depends on a host they did not name and can add it to the site.

Contract and smoke tests need a private test target, which the address policy refuses. A test-only
setting, `OUTRIDER_EGRESS_TEST_ALLOW_CIDR`, admits one CIDR. Only the test compose profile sets
it, and egress logs a warning at start while it is set.

### Scanners

Each scanner has an adapter in the runner: how to start the tool for a job, how to read its
progress, and how to turn its output into normalized findings.

| Scanner | Safe | Attack | Through egress | Session |
|---------|------|--------|----------------|---------|
| ZAP (Automation Framework, `zap.sh -cmd -autorun <plan>`) | Spider, wait for passive scan, report | Adds the active scan | Upstream proxy chain | A replacer rule per header |
| nuclei | HTTP templates without the intrusive, dos and fuzz tags, out-of-band off, update checks off | HTTP templates without the dos and fuzz tags, out-of-band on | `-proxy` | `-H` per header |
| testssl.sh | Full run against each host's TLS port | Same | `--proxy` | Not needed |

- Both levels also leave out, by id with nuclei's `-eid`, the few templates that reach a port or
  host outside the scan's scope on whatever target they run (`offScopeTemplates` in the nuclei
  adapter). Egress would refuse those requests, and the refusals would cut every scan's coverage
  short. A session scan also leaves out the two that need plain HTTP or port 80
  (`plainHTTPTemplates`), which its HTTPS-only scope refuses.
- nuclei's templates are baked into the image at a pinned nuclei-templates release, never fetched
  at run time. `scanners.toml` grows a field for that second pin, and `/scanner-upgrade` moves it
  together with nuclei.
- Each scanner runs with its own rate limits and a deadline per level, set by the job. The scan's
  scanners run in parallel, and only one scan runs at a time. More scans wait in a queue.

### A scan's lifecycle

`internal/scan` owns the scan state machine (HRA 2.1):

- Scan: `queued` to `running` to `completed`, `failed` or `cancelled`. A scan whose scanners
  partly failed is `completed`, with each scanner's result recorded beside it.
- Each scanner's run inside a scan: `pending`, `running`, then `completed`, `failed`,
  `cancelled` or `timed_out`.
- Starting a scan: write `scope.json`, then one job per scanner. Ending it, for any reason: remove
  `scope.json`, cancel what still runs, store results, delete the job directories.
- Guaranteed exits: a job past its deadline is cancelled and marked `timed_out`. A runner whose
  `status.json` stops changing for a set time is treated as failed. On start, `outrider` marks
  every `running` scan `failed` ("Outrider restarted mid-scan"). A `queued` scan stays queued,
  unless it had a session: the session lived only in memory, so that scan fails with "the
  session was lost in a restart, start the scan again".
- A run that was cancelled or timed out keeps the findings it produced, and every view marks them
  as partial.

### Findings

One normalized shape for every scanner: scanner, the scanner's rule id, title, severity, optional
confidence, optional CWE, description, solution, references, and locations (URL, method,
parameter, evidence).

- Severity is one of critical, high, medium, low, info. Each adapter maps its scanner's scale
  (ZAP's risk, nuclei's severity, testssl.sh's severity) onto it, and the mapping is part of the
  adapter's tests.
- A finding's fingerprint is the scanner, the rule id and the host. One rule firing on many URLs
  of a host is one finding with many locations.
- New and fixed compare fingerprints with the site's previous completed scan that matches this
  one on level, on having a session or not, and on the set of hosts. Any of those changing finds
  or misses whole areas, so without such an earlier scan the comparison says there is nothing to
  compare with. A scanner run that did not complete in either scan makes its findings neither new
  nor fixed: the comparison says it could not tell.
- A dismissal is a site, a fingerprint and an optional reason. Dismissed findings are hidden by
  default, listed under a filter, and left out of the export, which states how many were
  dismissed.

### Sessions

- The owner enters headers as `Name: value` lines in the new-scan form.
- They travel to the runners in `job.json` and nowhere else. The database records only that the
  scan had a session. The type that holds them redacts itself in logs (HRG), and adapters must not
  pass them where the tool would echo them into its own reports.
- Every request a scanner makes carries them. Egress makes sure those requests can only go to the
  site's hosts.
- A scan with a session runs over HTTPS only, so the session never crosses the wire in clear
  text: every start URL must be `https`, and egress refuses plain HTTP for that scan.
- A queued scan holds its session in memory only, until its jobs are written.

### API and UI

- A JSON API under `/api/v1` on the existing server, used only by the embedded UI. Progress is
  polled, no websockets.
- Pages: Sites (list, add, edit, delete), Site (its scans, and the findings of the latest scan
  with new and fixed marked), Scan (live progress per scanner, cancel, refused destinations,
  findings, export), and the New scan form (level, with the attack consequences stated next to
  the choice and an explicit confirmation, plus the optional session).
- UI copy, layout and components follow HRW.

### Request guard

The setup's final review deferred one security gap to the first feature that makes requests: the
server checks no `Host` header, so a page in the owner's browser could DNS-rebind a name to
`127.0.0.1:8730` and drive the API. This design fixes it before scans exist:

- The server answers only `Host` values on an allowlist: `127.0.0.1`, `localhost` and `[::1]` on
  any port or none, plus `OUTRIDER_HOSTS`, a new comma-separated setting (Beast's stack sets
  `outrider.example.ts.net:8730`).
- State-changing API requests must be `application/json` and must not be cross-site by Fetch
  Metadata. Beast's owner gate already refuses cross-site requests, and this makes every install
  do the same.

### Storage

SQLite in `${OUTRIDER_DATA}`, through a pure-Go driver, since the binary is built with CGO off.
Tables for sites, scans, scanner runs, findings and dismissals, with migrations embedded in the
binary and run at start. Scans and findings are kept until the owner deletes them. Deleting a site
deletes its scans, findings and dismissals.

### Testing

- Parsers: unit tests over recorded output from each scanner, kept as fixtures, covering the
  severity mapping and collapsing by fingerprint.
- Egress: table tests over the address policy (every refused range in IPv4 and IPv6, mapped
  addresses), scope matching, the no-re-resolve rule, and behaviour with no scope file.
- The job contract: tests that run the runner loop against a temporary directory with a fake
  scanner.
- Contract tests, `python make.py scanners test <name>`: start a test compose profile with egress
  (test CIDR allowed), the scanner, and a small deliberately vulnerable target of our own in
  `deploy/testtarget/`, run one Safe and one Attack job, and check the normalized findings against
  expectations. The target is ours so the expected findings stay stable: missing security headers,
  an exposed `.git/config`, a reflected XSS parameter, a weak TLS setup.
- `make.py smoke` starts the whole stack with the test target and the test CIDR, checks every
  container turns healthy, then runs one Safe scan through the API and checks that it completes
  with findings from all three scanners and that egress refused or could not reach nothing, so a
  Safe scan of a site stays inside its scope. This is the only test of the released `outrider`, egress
  and runners working together through the volumes, which the setup spec requires of a release.

### Release and install

- `make.py images` builds and the release pushes five images. Each new one is added to
  `images.IMAGES`, and `test_workflows.py` already fails when the release misses one.
- `compose.yaml` changes (new services, networks, volumes, `OUTRIDER_HOSTS`), so the release that
  ships this says so at the top of its notes, with the step to fetch the new file.
- Beast: copy the new `compose.yaml` asset into the stack, set `OUTRIDER_HOSTS` in its `.env`, and
  pin subnets for the two new networks in `compose.gate.yaml`, next to the 10.233 one.
- Beast's Docker address pools have about six free slots, and a smoke stack now takes three
  networks instead of one. CI's smoke must not exhaust them: it pins its networks to a reserved
  range or otherwise stays within one or two slots.

## Calls I made

The owner decided the rows in "Decisions the owner made". These are mine, each open to change:

- Volumes, not a network, between `outrider` and the rest, so no scanner can reach Outrider's API.
- ZAP, nuclei and testssl.sh as the first three scanners.
- One scan at a time, its scanners in parallel.
- Fingerprint by scanner, rule and host. Findings of two scanners about one issue stay separate.
- New and fixed compare with the previous scan at the same level, since an attack scan always
  finds more than a safe one.
- The export is a self-contained HTML file that prints to PDF.
- Attack scans allow nuclei's public interactsh servers. They see which payloads called back,
  and blind injection checks are lost without them.
- nuclei runs HTTP templates only, and ZAP runs its traditional spider only.
- Contract tests run against a vulnerable target of our own, not a public one like Juice Shop.
- A site's scope is the exact hosts of its start URLs, on ports 80, 443 and any port a URL names.
- The Host allowlist and the cross-site refusal on the API land in this work.
- A scan with a session is HTTPS only, enforced by egress, so the session is never sent in clear
  text.
- A queued scan's session lives in memory, and a restart fails that scan with a reason rather
  than run it logged out.
- Cancelled and timed-out runs keep what they found, marked partial.
- New and fixed need an earlier scan with the same level, session or not, and hosts.
- Smoke runs one real Safe scan, so a release proves the containers work together.

## Left to the builder

- Rate limits, deadlines, the stall timeout and memory limits per scanner and level.
- The exact nuclei tags and ZAP plan steps for each level, within the table above.
- Package names inside the subsystems, within HRA, and the Appendix A amendment that records them.
- The vulnerable target's code and how it serves weak TLS.
- How CI's smoke stays within Beast's address pools.
- Page layout and copy, within HRW.
