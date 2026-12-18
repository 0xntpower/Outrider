# Changelog

## 0.4.1

`compose.yaml` is unchanged. Run `docker compose pull`, then `docker compose up -d`. If `.env` sets `OUTRIDER_VERSION`, set it to `0.4.1` or `latest` first.

- **Export report** on a scan's page now saves the report. Before 0.4.1 it opened the dashboard's "Page not found" page.

## 0.4.0

`compose.yaml` is unchanged. Run `docker compose pull`, then `docker compose up -d`. If `.env` sets `OUTRIDER_VERSION`, set it to `0.4.0` or `latest` first.

- The images are built with Go 1.27.5, which fixes four standard-library advisories.
- The README is shorter.
- The repository's history was rewritten, and the GitHub releases of 0.1.0 to 0.3.2 were removed. Their images stay in the registry under their version tags, and their notes stay in CHANGELOG.md.

## 0.3.2

`compose.yaml` is unchanged. Run `docker compose pull`, then `docker compose up -d`. If `.env` sets `OUTRIDER_VERSION`, set it to `0.3.2` or `latest` first.

- A **Connect an agent** page, linked at the foot of the dashboard's navigation, gives the command that adds Outrider's MCP server to Claude Code, for the address you opened the dashboard at, with a button that copies it.

## 0.3.1

`compose.yaml` is unchanged. Run `docker compose pull`, then `docker compose up -d`. If `.env` sets `OUTRIDER_VERSION`, set it to `0.3.1` or `latest` first. As it starts, `outrider` adds a column to the scans table in its database, which needs nothing from you.

- A direct scan none of whose start URLs egress can reach, because a name does not resolve, an address is not public, or no connection succeeds, fails before any scanner runs, as a scan through Tor already did. Its error says what egress found, for example "No start URL answered: Outrider scans public addresses only, and 10.0.0.5 is not public." or "No start URL answered: example.com could not be reached." In 0.3.0 such a scan ran its scanners against egress's refusals, and nuclei could hold it for most of its time limit. A scan with some start URLs that answer runs as before, and so does one whose server takes the connection but gives that first request no answer.
- Egress no longer answers a scanner's http:// request with a page of its own. A request it refuses or cannot carry finds its connection closed, as an https:// one finds its tunnel never opened. In 0.3.0 an http:// site that went down got egress's 502 for every request, which nuclei reported as the site's missing security headers and feroxbuster counted as answers. Now those requests get no answer, and the coverage warning still names the start URL as unreachable.
- Only what a start URL names cuts a scan's coverage: a start URL's host and port that egress refused or could not reach, a start URL that redirects to a host or port the scan does not cover, such as `www.example.com` while you scan `example.com`, and a destination the scan may reach, such as an Attack scan's out-of-band servers, that does not resolve or is not at a public address. Other hosts on the site's own domain that its pages load from, such as `api.example.com`, and a start URL's host on a port no start URL names, no longer set the coverage warning. The scan's page and the export list them under **Other hosts of the site**, with a hint to add one as a start URL, and the API's scan view gives them as `other_hosts`. What a scan no longer finds on such a site lists under **Fixed since the earlier scan** again, not **Not found this time**.
- The new rule needs the start of the scan to have checked every start URL for a redirect. A scan with a session, a scan one of whose start URLs did not answer that check or answered it with a challenge or a 403, 429 or 503, and every scan from before 0.3.1 keep 0.3.0's rule, in which the site's other hosts, and a start URL's host on a port no start URL names, cut coverage.
- A scan is no longer compared with a blocked scan. New and fixed are measured against the latest earlier scan that was not blocked, so what a block hid no longer lists as new in the next scan. A scan whose earlier scans were all blocked has nothing to compare with, as a site's first scan.
- A blocked scan's page shows **Completed** in grey for each scanner that completed, as it already did for the scan itself.
- Outrider now counts Tor as ready only while Tor has finished bootstrapping and sees its own network live (`network-liveness`). A Tor that has lost its network and noticed it refuses new Tor scans, and ends a running one after 2 minutes, as a stopped Tor does. Tor notices only once it has timed 100 circuit builds, about 20 minutes after a new install first starts, and it starts counting again after each outage it notices. Until then a Tor scan runs as in 0.3.0 and ends blocked, not clean.
- For work on Outrider itself: `make.py` takes SIGTERM and SIGHUP inside the build container as it takes Ctrl-C, so `docker stop` on a run, or a closed terminal, still takes its test stacks down. The build container gets 120 seconds to stop, since Docker's default grace killed `make.py` partway through the teardown.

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
