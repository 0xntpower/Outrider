# Changelog

## 0.3.0

This release changes `compose.yaml`. Download `compose.yaml` from this release over the one beside your `.env`, then run `docker compose up -d`. Before that last command:

- If `.env` sets `OUTRIDER_VERSION`, set it to `0.3.0` or `latest`. The new containers have no image at an earlier version.
- Run `docker compose pull` after the new `compose.yaml` is in place. `up` alone keeps using the `latest` images it already has.
- Check that the address range `10.234.0.0/29` is free on the host. The new file pins a network to it, and if another Docker network holds part of it, `docker compose up` stops with Docker's "Pool overlaps" error, even on an install that never scans through Tor. The README's section on the Docker version and address range shows how to move it.
- Scans through Tor need Docker Engine 26.0.0 or later, or 25.0.5 or 23.0.11 or later in those release lines. `docker version --format '{{.Server.Version}}'` prints yours.

The new file adds three containers (`outrider-feroxbuster`, `outrider-egress-tor` and `outrider-tor`), two networks (`tor-link` and `tor-out`) and five named volumes (`job-feroxbuster`, `scope-tor`, `egress-tor-log`, `tor-data` and `tor-control`).

New in 0.3.0:

- Browser crawling at Attack: ZAP's Client Spider crawls from each start URL in Firefox. katana crawls in Chromium inside nuclei's job, then nuclei checks the pages and scripts it found for leaked keys and fuzzes the query parameters it found with its DAST templates.
- feroxbuster in every scan, which requests the words of SecLists wordlists to find paths a site serves but does not link to: `common.txt` at Safe, and at Attack two directory levels deep, with `raft-small-words.txt` added in a direct scan. It runs at 20 requests a second like ZAP and nuclei, so a direct scan now sends a site about 60 a second, up from 40.
- Scans through Tor, a route you pick for each scan: a Tor scan leaves only through Tor, carries no session and runs at 5 requests a second per scanner. A Tor scan's page lists the Tor exits it used.
- A Tor scan fails once Tor has stopped answering for 2 minutes.
- A scan the site blocked or challenged carries a blocked warning on either route and never reads as clean.
- A scan also gets the blocked warning when its feroxbuster run got no answer to half or more of at least 50 requests. A feroxbuster run that got no answer at all fails, so the paths an earlier scan found do not read as fixed.
- A blocked scan, or one whose coverage was cut short, as when an http:// site is down, lists what an earlier scan found and it did not under **Not found this time**, not as fixed. When such a scan finds nothing, its page and its export say that is not a clean result.
- A certificate check on both routes: a scan whose certificate on a host and port differs from the one an earlier scan recorded there is flagged **Certificate changed**.
- An MCP server at `/mcp`, through which an agent gets what the dashboard gives you, without sessions: no tool takes or returns one. `scan_start` at Attack answers with a question the agent is told to ask you, and the README's MCP section says what that does not stop.
- ZAP 2.17.1, nuclei 3.11.1 with nuclei-templates v10.5.3, katana 1.9.0, testssl.sh 3.2.5, feroxbuster 2.14.0 with the SecLists 2026.2 wordlists, and Tor 0.4.9.18.

Changed in scans with a session:

- A scan with a session now skips logout-like paths, a path segment or query value with logout, logoff, signout or signoff, except in the ways the README's list of a session scan's limits names, and refuses to start when a start URL is on one.
- nuclei leaves more templates out of a scan with a session: those that request a logout path, log in with digest authentication, or send requests without the session. It also drops a key template's result that names no key or may be the session itself. So the first scan with a session after the upgrade, compared with one from 0.2.x, can list those templates' results as fixed.

In the first scan after the upgrade, feroxbuster's findings are marked Unknown rather than new, since the 0.2.x scan it is compared with did not run feroxbuster.

One live test did not run: the check, through Tor, of what the scanners' browsers show a page about the host. It needs a public test page under the project's control, and none was available. The contract tests check those settings on a local test site, without Tor: both browsers show a page the time zone UTC, en-US as their first language and no WebRTC address.

## 0.2.1

`compose.yaml` is unchanged. Pull the new images and run `docker compose up -d`.

- nuclei's raw-request templates now work through `outrider-egress`. Until now each one waited until the site dropped the connection, about 15 seconds on Cloudflare, then failed without checking anything. On such sites that wait added up to more than nuclei's time limit, so nuclei timed out and the scan said findings may be missing. Egress's answer to a tunnel request now carries a header line, which nuclei's raw-request client needs before it goes on.

## 0.2.0

This release changes `compose.yaml`. Download `compose.yaml` from this release over the one beside your `.env`, then run `docker compose up -d`. Before that last command:

- If `.env` sets `OUTRIDER_VERSION`, set it to `0.2.0` or `latest`. The new containers have no image at an earlier version.
- Run `docker compose pull`, after the new `compose.yaml` is in place, so it fetches the new containers' images. `up` alone keeps using a `latest` image it already has.
- 0.2.0 is the first release that keeps a database in `OUTRIDER_DATA`. Check that the directory is owned by uid 65532, and if it is not, run `sudo chown 65532:65532 data`, with your `OUTRIDER_DATA` path in place of `data`. An `outrider` that cannot write there exits at start and restarts in a loop.
- If you reach the dashboard by any name other than `127.0.0.1`, `localhost` or `[::1]`, such as through a reverse proxy, add that name to `OUTRIDER_HOSTS` in `.env`, or the dashboard answers 403.

The new file adds four containers (`outrider-egress`, `outrider-nuclei`, `outrider-testssl` and `outrider-zap`), two networks, five named volumes and the `OUTRIDER_HOSTS` setting.

Outrider now scans websites:

- Sites, each a name and up to 20 start URLs. The hosts of the start URLs are the site's scope.
- Scans started by hand, one at a time, by ZAP 2.17.1, nuclei 3.11.1 with nuclei-templates v10.5.3, and testssl.sh 3.2.5, side by side. Safe, the default, runs ZAP's spider and passive checks and the nuclei templates not tagged intrusive, dos or fuzz. Attack adds ZAP's active scan and the intrusive templates, and only runs once you confirm the site's owner agreed.
- An optional session for a scan, pasted as request headers. It is sent over HTTPS only, never reaches the database, and is deleted when the scan's jobs end.
- `outrider-egress`, the scanners' only way out. It admits the running scan's hosts, and in an Attack scan nuclei's out-of-band servers, only at public addresses. It refuses everything else, and the scan's page lists what it refused or could not reach.
- One list of findings per scan, sorted by severity, with one rule's hits on one host collapsed into one finding. A dismissal holds in every scan of the site, and each scan marks what is new and what is fixed since the last scan it can be compared with.
- An export of each scan as one self-contained HTML file, which prints to PDF.
- `OUTRIDER_HOSTS`. The dashboard answers only loopback and the names listed there, and refuses changes a browser marks as coming from another site.

## 0.1.1

Checks that a release reaches installations.

## 0.1.0

First build: the repository, its gate, CI and release pipeline, and a placeholder page.
