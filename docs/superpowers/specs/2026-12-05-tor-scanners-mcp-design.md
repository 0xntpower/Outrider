# Outrider 0.3.0: more scanners, Tor scans and agent access

Status: draft for the owner's approval. Builds on the scanning design (`2026-12-02-scanning-design.md`), whose rules still hold unless this document changes them.

## Intent

0.2.1 scans a site with ZAP, nuclei and testssl.sh. Three gaps showed up in use:

- Single-page sites are barely crawled. A Safe scan of foresee-security.com (React) finished ZAP in 22 seconds with 3 findings, because ZAP's traditional spider follows links in HTML and a single-page site has almost none.
- Every scan leaves from Beast's own public address. The owner wants to choose, per scan, to send it through Tor "for anonymity".
- Only a person in the browser can drive Outrider. The owner wants agents to use it on their own, as they use the Voltz Deployment Panel through its MCP server, with the owner's approval needed only to start an Attack scan.

0.3.0 closes all three. It ships as one release, built as three plans in this order: scanners, Tor, MCP. The scanners come first so the Tor leak tests cover the final toolset, browsers included. MCP comes last so its tools cover the final API.

## Goals

Scanners (part A):
1. ZAP crawls with a real browser (its Client Spider), so single-page sites are covered.
2. nuclei runs its headless templates, with the Chromium its image already ships.
3. A fourth scanner, feroxbuster, finds files and directories nothing links to.
4. katana crawls the site headless inside the nuclei container at Attack, so nuclei can check the pages and JavaScript bundles it found for leaked keys and fuzz the parameters it found.

Tor (part B):
5. Each scan, at either level, can go through Tor instead of leaving from Beast's address.
6. A Tor scan reveals to the target and to anyone on the way no address, name, location or account of the owner, and no link to the owner's direct scans that Outrider can avoid. Three independent layers guarantee it, each failing closed on its own.
7. A site that blocks Tor never produces a clean-looking result.
8. The owner sees, when choosing Tor, that the scan will be slower and that many sites block Tor.

MCP (part C):
9. An agent can do through MCP what the owner can do in the UI: manage sites, start, follow and cancel scans, read and dismiss findings, export a report.
10. Starting an Attack scan waits for the owner's own yes, given in the agent's question dialog, with a confirmation the server signed for that exact call.

## Non-goals

- No other new scanners in 0.3.0. dalfox (XSS, Attack only) is the next candidate after this release. Ruled out with reasons in the research: nikto (resolves names itself, the scan network has no DNS), sqlmap (its license would cover the runner), wpscan (needs a paid-tier token), retire.js (already in ZAP as rule 10003).
- No Tor bridges. Beast's ISP may see that Beast uses Tor. The owner did not ask to hide that, and bridges slow every scan.
- No choice of Tor exit country.
- No MCP access from outside the owner's tailnet, and no second user. The gate in front of Outrider stays the only door.

## Anti-goals

- A Tor scan that sends anything from Beast's address, through any path, after any error. A Tor failure ends the scan, never falls back to a direct connection.
- A Tor scan the site blocked that reads as clean.
- A browser-based crawler that submits forms at Safe. Safe sends no form a person did not ask for.
- An agent that starts an Attack scan without the owner's yes.

## Decisions the owner made

- Order of the scanner work and the four picks: ZAP Client Spider, nuclei headless templates, feroxbuster, katana ("I agree with your recommended worth scanners to add and the order as well").
- Tor time limits "way bigger", "around 4 to 6 hours just in case".
- A short warning when Tor is chosen, and "ensure to not provide clean looking results when in reality the scans are simply blocked".
- Name resolution moves to the Tor exit ("okay").
- Approach B: a second, Tor-only egress with no direct route ("B works out").
- Tor at both levels: "the Tor mode should be available for both scan modes".
- The leak research must "really look into the implementation". It is `~/.claude/notes/outrider-0.2.0/tor-leak-audit.md` (45 vectors, 15 tests) and this design follows it except where the owner decided otherwise (Tor at Attack).
- MCP "very similar to the Claude MCP we have integrated for the deployments panel on Voltz", copied and refactored where that is less work and less error prone, with approval only for Attack scans.
- All three ship in the next version.

## Approaches

Tor:
- A. Today's egress gains a Tor mode chosen by a flag in the scope. Smallest change, but that egress has a direct route, so one bug or one fallback sends a Tor scan from Beast's address.
- B (chosen). A second egress, the same binary started in Tor mode, on a network whose only way out is the Tor container. Scanners stay shared and a Tor scan's jobs name the Tor egress as their proxy. A leak needs three separate layers to fail at once.
- C. Separate scanner containers for Tor scans. Four more containers (ZAP alone is 4 GiB) for nothing B does not already give, ruled out.

MCP:
- A (chosen). Copy the Voltz Deployment Panel's `internal/transport/mcp` (server, confirmations, tool catalogue, parity test) into Outrider and cut it down: one principal, no roles, Outrider's domain calls. It already solves statelessness, signed confirmations, call deadlines and keeping the tools in step with the web.
- B. Write a server from scratch on the same SDK. More code to get right for the same result.

katana:
- A (chosen). Inside the nuclei image and job, as a step before nuclei. Its output feeds nuclei, the image already has Chromium, and no new container is needed.
- B. Its own scanner container. katana finds endpoints, not issues, so on its own it would add no findings.

## Part A: scanners

### What Safe means for a browser

At Safe a browser-based crawler behaves like a visitor: it loads pages, follows links, clicks, and lets the page's own scripts send what they send (a GraphQL site posts even its reads). It never fills in or submits a form. Browsers reach egress through CONNECT tunnels, so egress cannot filter their methods, and the rule is held by each tool's settings and proven by the test target, which records every form submission. In 0.3.0 no tested browser crawler keeps to it: ZAP's Client Spider and katana's headless crawl both submit forms, and nuclei's headless templates cannot run here (A1, A2, A4), so Safe runs no browser crawler and every browser crawl is at Attack.

### A1. ZAP Client Spider

- First find out why a browser does not start in the ZAP container. `zap/plan.go` turns off the DOM XSS rule (40026) because it "spends over two minutes failing to start" one, and the cause was never recorded. Likely causes, to prove or rule out: Firefox as uid 65532 cannot write under `HOME` on the read-only root, or `/dev/shm` at Docker's 64 MB default is too small. Diagnose with one `docker run` of the image under the compose flags and a plan holding only a `spiderClient` job, and record the cause in the plan's comment.
- Add a `spiderClient` job after the traditional spider at both levels: `scopeCheck: Strict` (the default lets the browser fetch any host), one browser, `browserId: firefox-headless`, `maxDuration` from a share of the deadline in `split()`.
- Safe sends no form. Before the job runs at Safe, the contract test proves the Client Spider submits no form: the test target serves a form whose submission it records. If the spider submits forms and no option stops it, the job runs at Attack only, and the scan view says Safe uses the traditional spider alone.
- Once a browser starts, turn the DOM XSS rule back on at Attack.
- The contract test also proves that ZAP's rate limit covers the browser's requests and that the replacer adds the session headers to them.

### A2. nuclei headless templates

Dropped during the build (2026-12-06). nuclei 3.11.1's headless engine looks up each page's host with its own resolver and denies the page when the lookup fails, and the scan network resolves no names by design, so 22 of the 26 headless templates outside `dast/` (194 more need `-dast`) would fail on every real site. The other four set a header, which sends their pages through nuclei's own client and around that check, so `-headless` alone would run them. It also reads a dotless host as a path. A non-forwarding DNS stub in the scanner containers or a patched nuclei build would unblock the other 22, which is not worth a resolver or a fork while katana (A4) covers the same JavaScript-only paths and works in this network. What follows was the plan.

- Add `-headless` and `-pt http,headless`, with `-headc 2` and `-hbs 2`. The pinned image already has Chromium.
- Headless templates follow the same tag rules as HTTP templates: Safe leaves out `intrusive`, `dos` and `fuzz`, Attack leaves out `dos` and `fuzz`. Some untagged headless templates send XSS or redirect payloads at Safe, as some HTTP templates already do. The README describes Safe by what it runs, not by a promise.
- Raise nuclei's `mem_limit` to fit Chromium, measured in the contract run.

### A3. feroxbuster, a fourth scanner

- New image `ghcr.io/0xntpower/outrider-feroxbuster` built from the official release binary pinned by checksum, on distroless static, because the upstream image `epi052/feroxbuster` lags the releases, with the runner, uid 65532, a read-only root and a job volume `job-feroxbuster`, like the other scanners. `scanners.toml` pins it and `/scanner-upgrade` moves it.
- Safe: SecLists `common.txt` (4,751 words, pinned by checksum), no recursion, GETs only. Attack: `raft-small-words.txt` (43,007 words) with `common.txt`, whose file names (`web.config`, `.env`) it lacks, 43,897 words together, recursion depth 2.
- `--silent` so it makes no update check, `--proxy`, `--headers` for the session, `--rate-limit` and `--threads` from the job's rate, no `--time-limit` (at v2.14.0 it ends the run with exit code 1, as an interrupt does), so the runner's deadline stops it and the job ends timed out with partial findings like the other scanners', scope limited to the job's hosts, wildcard filtering on (catch-all routes of single-page sites answer 200 to every path).
- Findings: one rule per kind (a discovered path, and a higher severity for backup and configuration extensions), collapsed per host with the paths as locations, as the finding model already does.
- Limits: Safe 20 minutes per start URL, Attack 4 hours (R18).

### A4. katana inside the nuclei job

Changed during the build (2026-12-06): katana runs at Attack only in 0.3.0. Its headless crawl clicks every `<input type="submit">` it finds whether or not it fills forms, which submits the form around it, and its standard engine, the other way to run it, sends a POST, PUT or PATCH with no body for each htmx `hx-post`, `hx-put` or `hx-patch` attribute and asks its proxy for `http://burpsuite/` to see whether it is Burp Suite, a refusal on every scan. Safe scans therefore get no katana crawl in 0.3.0, and what follows describes Attack.

- The nuclei image gains the katana binary, built in a Go stage from the source archive of the release `scanners.toml` pins, with `katana.patch` applied, which bounds four waits that held 1.9.0's headless crawl until its crawl duration ended, and reports each bound that fires on its own timer, not one the crawl duration ended (R37, R38, R41).
- An Attack job runs katana first, on a share of the deadline: headless, `-fs fqdn` (the default `rdn` would reach sibling subdomains), `-jc -xhr` for JavaScript endpoints, the requests it made and found kept under `work/` without headers or bodies, form fill (`-aff`) in a job without a session, knowledge base off. A session job's crawl gets no `-aff` and gets `-cos` with the logout pattern instead (R27): a session job never requests a logout-like path, a path segment or query value naming logout, logoff, signout or signoff, as one may end the session, though the browser crawls still click a logout control that is an `<input type="submit">` or acts through a script, which can end it (R35), and a session scan whose start URL is on one, its text or its percent-decoded path and query, is refused when it starts (R42, R44). A Safe job runs nuclei alone.
- Where katana ran, nuclei's `http/exposures/tokens` templates fetch the pages and scripts katana found on the start URLs' origins (at most 100, one per path, scripts first, then the shallowest paths) and look for leaked keys, then its DAST templates fuzz the parameterized URLs katana found (at most 100, one per path and set of parameter names, the shallowest paths first, then those with more parameters, each with filled-in values over empty ones where the crawl found both, R39, R41), then nuclei runs as today against the start URLs, last, so it takes the fuzzing's time when there is nothing to fuzz. Changed during the build (R24): katana v1.9.0 writes no body for a URL that a page it already read links to, every script a page loads among them, so the planned offline `file/keys` scan of katana's stored responses would never see a bundle. The key check costs about 34 requests a URL, as nuclei clusters the templates. A key template's result that names no key, or names one of the session's values, is the owner's own session echoed by a page and is dropped.
- The runner's one-command adapter contract grows a sequence of steps, each with its share of the deadline and its own phase text. A step that outlives its share, a crawl's included, lets the later steps run and then times the job out with its findings partial, so a comparison never takes a finding the run did not reach as fixed (R29, in place of R25's exemption for a crawl, once katana's stall was fixed in the image's build). katana's own `-ct` still ends a crawl that has more to crawl, before its share, and that crawl is whole when it gave up on nothing. A step whose tool cut its own run short says so through its `Short`, and the job times out the same way: katana's crawl when one of the deadlines its patch adds fired on its own timer for a page (its load or state, a step back in history to it, or a document's body, R38, R41), and not for the body of anything else, after which the page goes on, ZAP's active scan or passive scan wait at its limit, feroxbuster's results past the 64 MiB Outrider reads. A spider or the Client Spider ending at its own `maxDuration` is a crawl its time bounds and stays normal. katana's file and the URL lists made from it stay under `work/`, which the runner deletes.

### Test target

The test target gains a route only JavaScript reaches, a planted fake API key in a bundle, an unlinked file, and a form that records any submission, so smoke and the contract tests can expect each new finding and prove Safe posts nothing.

## Part B: Tor scans

### Containers and networks

```
outrider             default only. Mounts job-* (rw), scope (rw), scope-tor (rw),
                     egress-log (ro), egress-tor-log (ro), tor-control (rw).
scanners             scan only (internal). Unchanged, feroxbuster added.
outrider-egress      scan + outbound. scope (ro), egress-log. Unchanged.
outrider-egress-tor  scan + tor-link, both internal. scope-tor (ro), egress-tor-log.
                     Same image as outrider-egress, started in Tor mode.
outrider-tor         tor-link (internal) + tor-out. tor-data (named, persistent),
                     tor-control. The only container on the Tor path with a way out.
```

- Only `outrider-egress` and `outrider-tor` have a network with a route out. Every scanner and `outrider-egress-tor` are on internal networks only. On Docker Engine 26.0.0, 25.0.5, 23.0.11 and later, Docker's DNS forwards nothing for a container on internal networks only, so a tool or browser that resolves a name itself gets nothing. Beast runs 29.8.2. The README states the minimum.
- `tor-link` and `tor-out` take pinned subnets outside Docker's default pools, like the existing networks.
- No scanner joins `tor-link`, so only the Tor egress reaches Tor's SOCKS port.

### The Tor client

New image `ghcr.io/0xntpower/outrider-tor`: Tor from the Tor Project's Debian repository, pinned like every other input, client only, its own uid, a read-only root. Tor's version is pinned in `scanners.toml` beside the scanners and `/scanner-upgrade` moves it. A Tor client below the network's required protocol versions stops working, so a Tor security release ships as a patch release of its own. Its configuration, from the audit:

```
ClientOnly 1
SocksPort <outrider-tor on tor-link>:9050 IsolateSOCKSAuth KeepAliveIsolateSOCKSAuth ExtendedErrors
SocksPolicy accept <outrider-egress-tor on tor-link>
SocksPolicy reject *
SafeSocks 1
WarnUnsafeSocks 1
DNSPort 0
TransPort 0
ControlPort 0
ControlSocket /run/tor-control/control.sock
ControlSocketsGroupWritable 1
CookieAuthentication 1
CookieAuthFile /run/tor-control/control.authcookie
DataDirectory /var/lib/tor
SafeLogging 1
```

- `tor-data` is a named volume, so Tor keeps its guards across restarts and shows Beast's address to as few relays as possible.
- `SafeSocks 1` refuses a request that names an address instead of a host, which catches any regression where the Tor egress resolves first. A Tor scan therefore needs host names: the server refuses a Tor scan whose start URL is an IP address, and says why.
- The control socket is mounted by `outrider-tor` and `outrider` only, never by a scanner or the Tor egress, because it answers Tor's guess at Beast's public address.

### The Tor egress

- Started with `OUTRIDER_EGRESS_TOR_SOCKS=<address>`, it never resolves a name and has no dialer but the SOCKS port. It refuses to start without the SOCKS address. Each admitted CONNECT and each forwarded plain HTTP request goes to Tor as a SOCKS5 CONNECT carrying the host name (address type 3), so the exit resolves it.
- Scope checks are as today (hosts, ports, HTTPS only with a session), except that `IsPublic` applies only to an IP-literal host, which the server already refuses for Tor scans.
- Isolation: the server writes a fresh random nonce into each Tor scope. The Tor egress sends it as the SOCKS user name and the scanner's client address as the password, so each scan and each scanner gets its own circuits. Plain HTTP uses one transport per scan, closed when the scope moves on. The server sends `SIGNAL NEWNYM` through the control socket when a Tor scan ends.
- A refused or failed connection answers the scanner with 403 or 502, as today, and never tries another path.

### The server

- A scan has a route: `direct` or `tor`, chosen at start, stored, shown, and part of what makes two scans comparable (level, session, hosts and now route), so new and fixed only compare scans of one route.
- Each egress has its own scope file on its own volume, and only one holds a scope at a time. A Tor scan clears `scope` before it publishes `scope-tor`, and a direct scan clears `scope-tor` first. The scope file and the jobs' proxy come from the scan's route, one field, so they cannot disagree. A Tor scan's request that reaches the direct egress meets no scope there and is refused.
- Before it writes any job, the server checks through the control socket that Tor has finished bootstrapping (`status/bootstrap-phase` at `PROGRESS=100`). Otherwise it refuses the scan and says Tor is not ready.
- A Tor scan carries no session. The scanners do not verify certificates, so a hostile exit could read and change HTTPS, and a session identifies the owner's account anyway. The server refuses one and says why.
- At Attack, the Tor scope admits nuclei's out-of-band servers, as the direct scope does, reached through Tor.
- Rate and time: Tor scans run each job at 5 requests a second, 4 at a time, with a flat deadline of 6 hours per job for ZAP, nuclei and feroxbuster and 2 hours for testssl.sh, whatever the number of start URLs (the direct rule multiplies by them, which for Tor could reach 100 hours). A job that runs out ends timed out, and its findings are kept as partial, as today.
- During a Tor scan the server records, through the control socket, the exits each circuit used. The scan page lists them. The export does not.
- The server still makes no outbound request of its own. Nothing about Tor scans adds one.

### Block detection

- When a Tor scan starts, the Tor egress fetches each start URL through Tor with a plain GET and classifies the answer: a Cloudflare or other challenge (for example `cf-mitigated: challenge`, a challenge or captcha page), or a 403, 429 or 503 wall carrying a known block signature. It never fetches a direct copy to compare against.
- Server and Tor egress share no network, so the request and the answer pass through files, as scopes and refusals do today: the server writes a probe request into `scope-tor`, the Tor egress writes the result into `egress-tor-log`. The exact format is the builder's.
- Every start URL blocked at the start: the scan ends at once with the reason "Blocked through Tor: the site challenged or refused Tor", before hours of scanning.
- Some blocked, or any blocked when the same probe runs again as the scan ends: the scan completes with a blocked warning, shown like the coverage warning, with the same weight on the scan page, the site page and the export. A scan with a blocked warning is never shown as clean.
- A block the scan itself sets off midway (a rate rule, a bot challenge) may not show on a probe, which runs on its own circuit. So ZAP and feroxbuster report what share of their answers were challenges, 403s or 429s, which both tools expose. Above a threshold the scan gets the same blocked warning. This holds for direct scans too, where a WAF can block Beast's address just the same.

### The new scan form

- A choice of route, Direct or Through Tor, at both levels.
- Choosing Tor shows one short warning: "Through Tor a scan takes hours, and many sites block or challenge Tor, which Outrider will report." The session field is disabled with a line saying why.
- When the site already has scans of the other route, a line says the two kinds can be linked by their pattern.

### The certificate check

The scanners do not verify certificates, so a hostile exit could serve its own and feed the scan false findings. testssl.sh already reports the site's certificate. Each scan stores its fingerprint, and when a scan's certificate differs from the site's earlier scans of either route, the scan page, the site page and the export flag it. A renewed certificate flags too, which the owner reads with the date in mind.

### Browsers

Every browser the scanners run (ZAP's Firefox, nuclei's and katana's Chromium) gets one hardened configuration for both routes, so a Tor scan does not stand out from a direct one by its browser: time zone UTC, language `en-US`, no WebRTC, a fresh profile per job, and for Firefox `privacy.resistFingerprinting`. No scanner service sets `TZ`, `LANG`, proxy variables, or mounts `/etc/localtime`.

### What a Tor scan cannot hide

The site, and a CDN in front of it, sees Tor exits and can tell a scanner from a person. A site scanned both directly and through Tor can link the two by request pattern. A browser reports Beast's CPU core count, which the same configuration on both routes does not hide. Pinning CPUs in the shipped compose file would depend on the host and cap nuclei, so this stays a known limit. The form says the first two, and the README says all three.

## Part C: MCP

### Shape

- A second transport beside the HTTP API: `internal/transport/mcp` (package `mcptransport`), served at `/mcp` on the server's port, behind the same request guard, calling the same domain layer. Built on `github.com/modelcontextprotocol/go-sdk`, stateless, so a restart loses nothing.
- Copied from the Voltz Deployment Panel's `src/deploypanel/internal/transport/mcp` and cut down: one principal (the owner), no roles, no typed confirmations, no links to web dialogs, Outrider's domain calls. The parity test comes too, adapted: every API route is an MCP tool or listed as web only with a reason.
- Who can call it: whoever passes the gate, which today means the owner's Tailscale identity through Tailscale Serve. A client on the owner's tailnet devices adds it with `claude mcp add --transport http outrider https://<host>:8730/mcp`. Clients send JSON with no browser Fetch Metadata, which the request guard admits.

### Tools

Grouped like the panel's view and act tools (exact names and argument shapes are the builder's, kept in step with the API by the parity test):
- `sites_view`: list sites, or one site with its start URLs and scans.
- `site_change`: create, update, delete a site.
- `scan_start`: level (Safe by default), route (direct or Tor). It takes no session: a session pasted through an agent would sit in the agent's transcript, so sessions stay in the UI.
- `scans_view`: a site's scans, or one scan with its runs, phases, coverage, blocked warning, refusals and, for Tor, its exits.
- `scan_act`: cancel, delete.
- `findings_view`: a scan's findings with the comparison (new, fixed, dismissed), filtered.
- `finding_act`: dismiss with an optional reason, restore.
- `scan_export`: the scan's self-contained HTML report.
- `status_view`: version, and whether Tor is ready.

The server's instructions to the model state what Outrider is, that it scans only sites the owner may scan, what Safe and Attack mean, and that an Attack start needs the owner's yes.

### Confirming an Attack scan

- `scan_start` at Attack does nothing at first. It answers with the question to put to the owner ("Start an Attack scan of <site> through <route>? It sends attack payloads to <hosts>.") and a confirmation the server signed over the tool, the call's arguments and what it binds (the site's hosts), with an expiry of 24 hours, as the panel does.
- The agent asks the owner in its client's own question dialog and, only on a yes, calls again with the same arguments and the confirmation. A confirmation for other arguments, a changed site, or after expiry is asked again.
- The signing key is generated at the server's first start and kept in the database, never in a file outside `OUTRIDER_DATA`, never logged.
- The server cannot tell who answered. The instructions tell the model the owner's answer is the only thing that counts, as the panel's do.
- The confirmation holds for agents that use MCP. Any process on the owner's devices passes the gate, so an agent with a shell could start an Attack scan through the REST API, as the UI does. Closing that needs a login Outrider does not have, which is out of scope. The README says so.

## Testing

Gate and contract tests (in `make.py check` and the test stack, no real Tor needed):
- Scanners: contract runs of each changed scanner against the test target, with the new findings expected, Safe proven to post no form, and the session proven to reach browser requests. Smoke expects a finding from each of the four scanners.
- Tor, from the audit: T1 no local resolution in Tor mode (a resolver that fails the test if called, a fake SOCKS server that must see address type 3), T2 no fallback (a refusing SOCKS server gives 502, a trap dialer is never called, Tor mode without a SOCKS address does not start), T3 isolation (credentials differ between scans, no connection reused), T4 headers (what the upstream receives equals what the client sent, minus hop-by-hop and `Proxy-` headers), T5 the server's rules (Tor plus session refused, IP literal refused, scope files and proxies by route), T6 compose invariants (which service is on which network and mounts which volume, no locale or proxy variables on scanners), T7 a Tor scan of the test target through a recording fake SOCKS forwarder, with every connection arriving from the forwarder and none logged by the direct egress.
- Block detection: a fake challenge page and a 403 wall classify as blocked, an ordinary page does not.
- MCP: the panel's server, confirmation and parity tests, adapted. An Attack start without a confirmation, with a wrong one, an expired one, or one for other arguments starts nothing.

Live, by hand before the release (real Tor, so not in CI): T8 to T15 from the audit (no DNS for a canary name leaves Beast, every packet of a Tor scan goes to a Tor guard, what the canary saw came from Tor exits and carries nothing of Beast or the owner, circuits per scan, fail closed when Tor stops mid-scan, browser fingerprints, isolation across scans, Docker's internal DNS). The canary is ProjectDiscovery's public interactsh servers (the owner's choice): each run gets a unique `oast.*` subdomain that logs the DNS queries for it with the resolver's address, and every HTTP request with its source address and headers. They are not behind Cloudflare, so they do not challenge Tor. The agent runs the captures on Beast over ssh, on a 0.3.0 stack that runs beside the live install under its own project and container names, as the test stacks do.

## Release and install

0.3.0 changes `compose.yaml`: three new containers (`outrider-feroxbuster`, `outrider-egress-tor`, `outrider-tor`), new networks (`tor-link`, `tor-out`), new volumes (`job-feroxbuster`, `scope-tor`, `egress-tor-log`, `tor-data`, `tor-control`). The release notes open with the compose download step, as 0.2.0's did. On Beast the two new networks get pinned subnets in `compose.gate.yaml` beside the existing three, and the new containers get the Outrider icon.

## Calls I made

- Tor scans take no session (the audit's reasoning: exits can read HTTPS the scanners do not verify, and a session names the owner's account).
- A Tor scan needs host names, not IP addresses (`SafeSocks 1`).
- Tor scans run at 5 requests a second with a flat 6-hour deadline per job (2 hours for testssl.sh), the owner's 4 to 6 hours as a ceiling, not multiplied by start URLs.
- At Safe a browser crawler may click and let the page's scripts send their requests, and never fills or submits a form.
- Block detection also reads ZAP's and feroxbuster's share of challenges, 403s and 429s, on both routes.
- The certificate check from the audit (C2) is in, on both routes. CPU pinning (F4) is not: the core count stays a known limit.
- Tor's pin lives in `scanners.toml` and `/scanner-upgrade` moves it.
- The MCP approval is cooperative, as the panel's is: it binds agents that use MCP, not a process that calls the REST API directly.
- Exits are recorded and shown on the scan page, kept out of the export.
- One hardened browser configuration for both routes, so Tor scans do not stand out by their browser.
- No bridges and no exit country choice.
- Headless nuclei templates follow the same tag rules as HTTP templates.
- feroxbuster wordlists and recursion as the research proposed.
- MCP takes no sessions and adds no access path beyond the existing gate.
- MCP comes from the panel's code, cut down, not written fresh.
- Three plans in the order scanners, Tor, MCP, one 0.3.0 release.

## Left to the builder

- The probe request and result file formats, and the block signatures beyond the ones named here.
- The step mechanism in the runner for katana then nuclei, and how a job's deadline is shared between steps.
- Exact MCP tool names and argument shapes, held to the API by the parity test.
- Memory limits for the browsers, measured.
- The control socket client (a small one written for the three commands needed, or a library).
