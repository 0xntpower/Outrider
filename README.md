<p align="center">
  <img src="assets/outrider.svg" alt="Outrider icon" width="120">
</p>

# Outrider

Outrider is a Self-hosted website security scanning orchestrator. It runs several popular web security scanners as one scan, uses each for what it's best at, and gives you a single clean report to go through. It ships as a Docker Compose app for x86-64 (amd64) Docker hosts, Unraid included. There is no arm64 image yet.

A scan runs four scanners side by side: ZAP, nuclei, testssl.sh and feroxbuster, with katana crawling the site for nuclei in an Attack scan. A scan leaves from your host's address or through Tor, and an agent can use Outrider through its MCP server.

## Status

Outrider is early, and it is built for one owner: there is no login, for the dashboard or for agents, no user accounts and no scheduled scans. Before a release is published, the release pipeline runs two Safe scans of a small, deliberately vulnerable test site, one direct and one through a stand-in for Tor, and checks that each completes with a finding from each of the four scanners.

## Keep it private

Outrider scans any public site it is given, attack payloads included. Anyone who can reach its dashboard can use it to scan or attack any site on the internet from your IP address. Never expose it to the internet or to people you do not trust.

`compose.yaml` publishes the dashboard on `127.0.0.1` only, through `OUTRIDER_BIND`. Leave that default alone. To use Outrider from another machine, open an SSH tunnel to the Docker host instead of changing the bind address:

```sh
ssh -L 8730:127.0.0.1:8730 user@docker-host
```

Then open http://127.0.0.1:8730 on the machine you ran it from.

The dashboard answers only requests addressed to `127.0.0.1`, `localhost` or `[::1]`, on any port, or to a name listed in `OUTRIDER_HOSTS`. Any other name gets a 403, so a web page cannot reach the dashboard through a DNS name it points at your machine. It also refuses a change that the browser marks as coming from another site. If you reach Outrider through a private reverse proxy such as Tailscale Serve, add the name your browser uses to `OUTRIDER_HOSTS`, with its port, for example `docker-host.your-tailnet.ts.net:8730`. A browser leaves ports 443 and 80 out of the name it sends, so for a proxy on those ports, list the name without a port.

## Install with Docker Compose

You need an x86-64 (amd64) host with Docker and the Compose plugin. Every install needs the address range `10.234.0.0/29` unused on the host, and scans through Tor need a recent Docker Engine, as [Docker version and address range](#docker-version-and-address-range) explains. The containers' memory limits add up to about 7.5 GB, 4 GB of it ZAP's and 2 GB nuclei's.

Make a directory for Outrider and download `compose.yaml` into it:

```sh
mkdir outrider && cd outrider
curl -fsSL -o compose.yaml https://github.com/0xntpower/Outrider/releases/latest/download/compose.yaml
```

Every setting has a default. To change one, download the settings template as `.env` beside `compose.yaml` and edit it:

```sh
curl -fsSL -o .env https://github.com/0xntpower/Outrider/releases/latest/download/env.example
```

| Variable | Default | What it sets |
|----------|---------|--------------|
| `OUTRIDER_VERSION` | `latest` | The image tag: a release version such as `0.2.0`, or `latest` |
| `OUTRIDER_BIND` | `127.0.0.1` | The host address the dashboard is published on |
| `OUTRIDER_PORT` | `8730` | The host port the dashboard is published on |
| `OUTRIDER_HOSTS` | empty | Other names the dashboard answers to, comma-separated, each `host` or `host:port` (see [Keep it private](#keep-it-private)) |
| `OUTRIDER_DATA` | `./data` | The host directory Outrider keeps its database in |

Outrider runs as uid 65532, so create the data directory with that owner. If you changed `OUTRIDER_DATA`, use that path instead of `data`:

```sh
mkdir -p data && sudo chown 65532:65532 data
```

Start it:

```sh
docker compose up -d
```

Open http://127.0.0.1:8730. From a shell, `curl http://127.0.0.1:8730/healthz` returns the running version.

## Install on Unraid

Outrider runs on Unraid through the Compose Manager plugin.

1. Install **Compose Manager** from the Apps tab.
2. Open the Unraid terminal and create the data directory:

   ```sh
   mkdir -p /mnt/user/appdata/outrider/data && chown 65532:65532 /mnt/user/appdata/outrider/data
   ```

3. On the Docker tab, in the Compose section, click **Add New Stack** and name it `outrider`.
4. Click the gear icon next to the stack, then **Edit Stack**, then **Compose File**. Paste the contents of `compose.yaml` from the [latest release](https://github.com/0xntpower/Outrider/releases/latest) and click **Save Changes**.
5. Open **Edit Stack** again, choose **ENV File**, enter this line and save:

   ```
   OUTRIDER_DATA=/mnt/user/appdata/outrider/data
   ```

   Without it, `./data` resolves to the stack's folder on the flash drive. The other variables in the table above go in the same file.
6. Click **Compose Up**. Turn on **Auto Start** if Outrider should start with the array.

The dashboard listens on the server's own `127.0.0.1:8730`. Reach it with the SSH tunnel from [Keep it private](#keep-it-private), using your server's name or address, for example `ssh -L 8730:127.0.0.1:8730 root@tower`. SSH has to be turned on under Settings > Management Access.

## Using Outrider

### Add a site

On the Sites page, choose **Add site**. A site is a name and up to 20 start URLs, one per line, each `http://` or `https://`. Write an internationalized domain name in its `xn--` form.

The hosts of the start URLs are the site's scope. A scan reaches those exact hosts, on ports 80 and 443 and any port a start URL names, and in an Attack scan nuclei's out-of-band servers. It reaches nothing else. A subdomain is a host of its own: a site whose only start URL is on `example.com` never reaches `www.example.com`.

### Start a scan

On the site's page, choose **Start a scan**, pick a level and a route, add a session if the scan needs one, and start it. Outrider runs one scan at a time, and a scan started while another runs waits in a queue. ZAP, nuclei, testssl.sh and feroxbuster run side by side, and the scan's page shows each one's progress. **Cancel scan** stops them. nuclei, testssl.sh and feroxbuster keep what they found so far, marked partial, and ZAP keeps nothing.

**Direct**, the default route, scans from your host's address. **Through Tor** scans from Tor exits. Choosing it turns the **Session** field off and shows a warning that the scan takes hours and that many sites block or challenge Tor. A Tor scan takes no session and no start URL on an IP address, and Outrider refuses one until Tor is ready. [Scanning through Tor](#scanning-through-tor) gives its rate, time limits and checks.

In a direct scan, ZAP, nuclei and feroxbuster are each held to 20 requests a second, 4 at a time, so the site sees about 60 a second from the three on average. testssl.sh sends few. The busiest second can see more: nuclei's and feroxbuster's limiters each let up to twice their rate through in one second, and in an Attack scan katana's browser does not keep to the rate at all, since a page loads its resources at once. At these rates a Safe scan of the small test site takes about 13 minutes. A site with more pages or more start URLs takes longer.

Each scanner has a time limit in a direct scan:

| Scanner | Safe | Attack |
|---------|------|--------|
| ZAP | 30 minutes per start URL | 2 hours per start URL |
| nuclei | 45 minutes per start URL | 90 minutes per start URL |
| testssl.sh | 10 minutes per start URL | 10 minutes per start URL |
| feroxbuster | 20 minutes per start URL | 4 hours, however many start URLs |

A scanner that runs out of time ends timed out, with its findings marked partial. A scanner that cut its own run short ends timed out the same way: nuclei in an Attack scan when katana's crawl gave up waiting on a page or one of its steps ran out of its share of the time, ZAP when its passive or active scan reached its limit with work left, and feroxbuster when its results pass the 64 MiB Outrider reads. A scan lasts as long as its slowest scanner, so an Attack scan of one start URL can take up to 4 hours.

If Outrider restarts during a scan, that scan fails with "Outrider restarted mid-scan". A queued scan stays queued, unless it has a session (see [Sessions](#sessions)).

### Safe and Attack

| Scanner | Safe | Attack |
|---------|------|--------|
| ZAP | Crawls from the start URLs with its spider and runs its passive checks on what it finds | Adds ZAP's Client Spider, which crawls from each start URL in Firefox, running each page's scripts and submitting the forms it finds, then ZAP's active scan, which sends attack payloads, injection and XSS among them, to what the two spiders found |
| nuclei | Runs its HTTP templates, except the intrusive, dos and fuzz ones, with no out-of-band checks | First katana crawls the start URLs in Chromium, running each page's scripts and, in a scan without a session, filling in and submitting the forms it finds. nuclei's key templates then look for leaked keys in up to 100 of the pages and scripts it found, and its DAST templates fuzz the query parameters of up to 100 of the URLs it found. Last, nuclei runs its HTTP templates over the start URLs, the intrusive ones and the out-of-band checks included. That run never uses the dos and fuzz templates, nor the few that always reach a port or host outside the scan, which egress would refuse |
| testssl.sh | Tests the TLS setup of each HTTPS host and port | The same as Safe |
| feroxbuster | Requests each of the 4,751 words of SecLists' `common.txt` in each start URL's directory, to find paths the site serves but does not link to, and goes no deeper | Adds `raft-small-words.txt`, 43,897 words in all, and requests them in each start URL's directory and again in each directory it finds there |

Safe is the default. It runs ZAP's spider and passive checks, the nuclei templates that nuclei-templates does not tag intrusive, dos or fuzz, testssl.sh, and feroxbuster with `common.txt`. It runs no browser. Those tags are upstream's, so Safe is only as gentle as they are: a template that sends an exploit without the intrusive tag runs at Safe. Attack submits the site's forms with attack payloads, so it can send email and create records such as accounts or orders. The form asks you to confirm that the site's owner agreed to the attack scan, and the server refuses one without that confirmation.

nuclei runs none of its headless templates. Its headless engine looks up each page's host itself, and the scanners' network resolves no names. katana's crawl and ZAP's Client Spider give an Attack scan its browser coverage instead. Through Tor, feroxbuster requests `common.txt` alone at both levels, as [What a Tor scan takes](#what-a-tor-scan-takes) explains.

nuclei's out-of-band checks need a server the site can call back to, so an Attack scan may also reach ProjectDiscovery's public interaction servers, under `oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun` and `oast.me`. Those servers see the callbacks the site makes.

### Sessions

To scan pages behind a login, paste headers from your logged-in browser into **Session**, one `Name: value` per line, such as a `Cookie` or an `Authorization` header. ZAP, nuclei and feroxbuster send them with every request, and in an Attack scan katana's crawl sends them to the start URLs' hosts. testssl.sh does not use them. A session holds up to 10 headers, no name twice, and no `#` in a value, which nuclei would cut off. katana's browser takes a `Cookie` header as cookies and drops each pair in it that has no `=`, so that part of the session does not reach the site during the crawl, though nuclei, ZAP and feroxbuster still send it.

A scan with a session runs over HTTPS only. Every start URL of the site must be `https`, and the scan never connects on port 80, so the session never crosses the network in clear text. The database records only that the scan had a session. Outrider holds the headers in memory until it hands the scanners their jobs, and each scanner deletes its copy when its job ends. A queued scan with a session fails if Outrider restarts before the scan starts, because the session is gone. Start it again.

A scan with a session keeps off logout paths, URLs with logout, logoff, signout or signoff, or a variant such as log-out or sign_out, in a path segment or a query value, since many sites end the session on any request to one. feroxbuster leaves those words out of its wordlists, ZAP and katana keep their crawls off those paths, and nuclei leaves out the templates that request one. The limits below name the ways katana's crawl can still reach one. Outrider refuses to start a scan with a session when a start URL is on such a path. nuclei also leaves out the templates whose requests would reach the site without the session, those that log in with digest authentication among them. A page can echo the session back, so a key template's result that names no key, or whose key may be part of the session, is dropped.

A scan with a session still has these limits:

- katana fills in no form when the scan has a session, so an Attack scan with one can find less behind forms than one without.
- katana's crawl can still end the session by clicking an `<input type="submit">` logout button, which submits its form to the logout path, or by following a redirect from a page in scope into a logout path. ZAP's crawls cannot: its spider skips logout paths, and ZAP answers its Client Spider's request to one itself. A logout path with none of the words above, such as `/session/end`, is not kept off: any scanner's request to it ends the session, and so does ZAP's spider or katana submitting its form at Attack.
- Either browser crawl can end the session through a control with no logout text that logs out through a script.
- `delete`, `remove`, `unsubscribe` and words like them stay in feroxbuster's wordlists, so it requests those paths with the session.
- Outrider does not notice when the session expires during the scan and the site sends the scanners to an identity provider's login, so the rest of the scan runs logged out.

### Scope and refused destinations

The scanners sit on a Docker network with no route out. Their only way out is an egress proxy, `outrider-egress` in a direct scan and `outrider-egress-tor` in a scan through Tor, which admits a connection only to the running scan's hosts and ports, or in an Attack scan to nuclei's out-of-band servers. `outrider-egress` admits one only when every address the host resolves to is public. It always refuses private, loopback, link-local and shared (CGNAT, which Tailscale uses) addresses, so neither a DNS record nor a redirect can send a scan into your network. `outrider-egress-tor` resolves no name: it hands each connection it admits to Tor with the host's name, and the Tor exit resolves it.

When a site redirects to a host you did not name, or a scanner follows a link to one, egress refuses those requests. It answers none of them with a page of its own: a refused http:// request finds its connection closed, as a refused https:// one finds its tunnel never opened, so no scanner reports egress's refusal as a page of the site's. Coverage is cut short when egress refuses, or cannot connect to, a host and port a start URL names, and when a destination the scan may reach, such as an Attack scan's out-of-band servers, does not resolve or is not at a public address. The scan's page then warns and lists those destinations, grouped by host, and the export lists them too. A start URL's host and port that egress cannot connect to is listed as unreachable, so a site that is down never reads as clean. A start URL that redirects to a host or port the scan does not cover cuts coverage too, whether the host is on the site's own domain, such as `www.example.com` while you scan `example.com`, or on another site. As a scan without a session starts, Outrider requests each start URL through egress and lists such a redirect with the warning, naming the start URL and the host it leads to. A scan with a session lists none: that request carries no session, and a start URL that sends a visitor without one to a login page does not send the scanners there, since they carry it. To scan such a host, add a start URL on it to the site and scan again.

Other hosts on the site's own domain that its pages load from, such as `api.example.com` or `cdn.example.com`, and the start URLs' own hosts on a port no start URL names, are listed under **Other hosts of the site**, with a hint to add one as a start URL to scan it. They do not set the warning, so what a scan no longer finds still lists as fixed. That needs the start of the scan to have checked every start URL for a redirect, so three kinds of scan keep the rule of 0.3.0, in which those hosts cut coverage: a scan with a session, a scan one of whose start URLs did not answer that check or answered it with a challenge or a 403, 429 or 503, and a scan made before 0.3.1. In each, a start URL that redirects within the site shows only as a refused host. Hosts on other domains, such as the fonts, analytics and CDN files a page loads, are listed apart under **Not fetched from other sites**, and do not set the warning either. The API's scan view gives the three lists as `refusals`, `other_hosts` and `third_party`.

As a direct scan starts, Outrider requests each start URL through egress. When egress can reach none of them, because a name does not resolve, an address is not public, or no connection succeeds, the scan fails before any scanner runs, and its error says what egress found, for example "No start URL answered: Outrider scans public addresses only, and 10.0.0.5 is not public." or "No start URL answered: example.com could not be reached." So a scan of a site that is down, of a LAN address, or of a name that leads to a private or Tailscale address ends at once, rather than run its scanners against egress's refusals until their time limits. A start URL whose server takes the connection but gives that request no answer does not end the scan, since the scanners may still reach it, such as a server with old TLS that only testssl.sh and ZAP speak. When some start URLs answer, the scan runs. A scan through Tor, which takes no IP address as a start URL, fails when no start URL answers through Tor at all, with "No start URL answered through Tor", as [Blocked scans](#blocked-scans) describes.

### Findings, dismissals, new and fixed

A scan's findings are one list sorted by severity: critical, high, medium, low and info. A rule that fires on many URLs of one host is one finding with all of its locations, up to 100 listed and the full count shown. Each scanner reports its own findings, so two scanners that find the same issue give two findings. A site's page shows the findings of its latest completed scan, with its level, and says first which of its scanners did not complete and whether its coverage was cut short.

Open a finding to see its details, and choose **Dismiss** to mark it a false positive, with a reason if you want one. A dismissal holds in every scan of the site, later ones included. Dismissed findings move under the **Dismissed** filter, and **Restore** brings one back.

A scan is compared with the site's latest earlier completed scan that has no blocked warning and matches it on level, on route, on whether it had a session, and on hosts. A blocked scan is never the one compared with, since what the block hid would then list as new. The **New** filter lists the findings that earlier scan did not have, and **Fixed since the earlier scan** lists the ones it had that are gone. When a scanner did not complete in one of the two scans, its findings are marked **Unknown** instead of new, and it adds nothing to the fixed list. With no such earlier scan, the page says there is nothing to compare with yet.

Fixed means the scanners did not find it this time. A crawler's reach can vary between two scans of an unchanged site, so a finding on a page it missed this time lists as fixed too. On a scan with a blocked warning, or whose coverage was cut short, the list is titled **Not found this time** instead, since the block or what the scan could not reach may be why.

A blocked warning and a changed certificate show on the scan's page, on the site's page and in the export, as [Blocked scans](#blocked-scans) and [Changed certificates](#changed-certificates) describe.

### Export

**Export report** on a scan's page downloads the scan as one HTML file. It states which scanners ran, at which level, on which route, and which did not complete, ahead of the findings, with the scan's blocked warning and its changed certificate when it has them. It never lists a Tor scan's exits. It leaves out the dismissed findings and says how many there were, and it says whether the scan had a session without holding it. The file loads nothing and runs no script, so it reads the same opened from disk. To make a PDF, print it from the browser.

### Use Outrider from an agent (MCP)

Outrider serves an MCP server at `/mcp` on the dashboard's port. It sits behind the same Host and cross-site rules as the dashboard, so an MCP client reaches it where a browser reaches the dashboard. Add it to Claude Code through the SSH tunnel from [Keep it private](#keep-it-private):

```sh
claude mcp add --transport http --scope user outrider http://127.0.0.1:8730/mcp
```

Or through a private proxy whose name is in `OUTRIDER_HOSTS`:

```sh
claude mcp add --transport http --scope user outrider https://<host>:8730/mcp
```

The dashboard's **Connect an agent** page, at the foot of its navigation, gives this command for the address you opened the dashboard at, with a button that copies it.

The tools do what the dashboard does: `status_view` gives the version and whether Tor is ready, `sites_view` and `site_change` read and change sites, `scans_view`, `scan_start` and `scan_act` read, start, cancel and delete scans, `findings_view` and `finding_act` read findings and dismiss or restore them, and `scan_export` gives a scan's HTML report.

Sessions stay in the dashboard. No tool takes or returns one, so an agent starts only scans without a session.

An Attack start asks you first. `scan_start` at the Attack level starts nothing and answers with a question and a confirmation. Outrider's instructions tell the agent to ask you that question in its own question dialog and to send the confirmation back only on your yes. A confirmation starts one scan.

The confirmation holds only for an agent that follows those instructions. The answer that asks the question also carries the confirmation, so an agent that ignores them can send it back without asking you. So can an agent steered by text from a scanned site, which reaches it through `findings_view` or `scan_export`. The confirmation also binds only agents that use MCP. Any program that can reach the dashboard can start an Attack scan through the JSON API, as the dashboard does, so an agent with a shell on a machine that reaches Outrider is not held by it. Closing that needs a login, which Outrider does not have.

## Scanning through Tor

A scan can leave through Tor instead of from your host's address. On the new scan form, choose **Through Tor** under **Route**, at either level. The scan's requests then leave from Tor exits, and the site never sees your host's address. They leave only through `outrider-egress-tor`, which looks up no name and hands each connection to Tor with the host's name, so the Tor exit resolves it, not your network. **Direct**, the default, scans from your host's address. Each Tor scan, and each scanner in it, gets Tor circuits of its own, and Outrider asks Tor for new circuits when a scan ends.

The route shows on the scan's page, in the site's list of scans and in the export. A Tor scan's page also lists the Tor exits Outrider saw its circuits use, which the export leaves out. Outrider looks every 15 seconds and once more as the scan ends, so a circuit that came and went between two looks is not listed.

Tor connects to the Tor network when Outrider starts, which takes a few minutes. Until it has, Outrider refuses to start a Tor scan and says Tor is not ready. It refuses one too while Tor itself sees its network down. A Tor scan that waits in the queue is checked again when its turn comes, and if Tor is not ready then, after a host reboot for example, the scan fails with "Tor was not ready when the scan was to start". Start it again once Tor is up.

### What a Tor scan takes

- A Tor scan takes no session. The scanners do not check certificates, so a Tor exit could read a session, and a session names your account anyway. The form turns the **Session** field off, and Outrider refuses a Tor scan that carries one.
- Its start URLs need host names, not IP addresses. Outrider's Tor client refuses a request for an IP address, so Outrider refuses a Tor scan of a site with a start URL on one, and names each such URL.
- It takes hours. Each scanner sends 5 requests a second through Tor, 4 at a time, a quarter of the direct rate, so ZAP, nuclei and feroxbuster together send the site about 15 a second. At that rate nuclei's Safe templates alone take about an hour for each start URL. In an Attack scan, katana's browser loads each page's resources at once, as many as the page asks for, above the Tor rate.
- Each scanner's time limit is fixed: 6 hours, and 2 for testssl.sh, however many start URLs the site has. A scanner that runs out of time ends timed out. Outrider runs one scan at a time, so a Tor scan that uses its whole limit keeps the next scan waiting for more than 6 hours.
- feroxbuster requests the Safe wordlist (4,751 words) at both levels, and an Attack scan still searches each directory it finds. The Attack list's 43,897 words would take about 2.4 hours per directory at 5 a second.

### Blocked scans

Many sites block or challenge Tor. A scan Outrider finds blocked is never shown as clean. Its page shows a blocked warning with the reason, and **Completed** in grey, not green, for the scan and for each scanner that completed. The site's page and its list of scans mark the scan blocked, and the export says so too.

As a Tor scan starts, and again when its scanners finish unless you cancelled it, `outrider-egress-tor` requests each start URL through Tor with a plain GET that carries Tor Browser's user agent. An answer counts as blocked when it is a Cloudflare challenge or a known block or captcha page from Cloudflare, Akamai, Imperva, PerimeterX, Wordfence, Sucuri, AWS WAF, hCaptcha, reCAPTCHA or DataDome. Most of those count only on a 403, 429 or 503, so a page that merely embeds a captcha is no block. A bare 403, 429 or 503 is no block either, since a site also answers with one for reasons of its own, such as a private path or an overloaded server. A start URL that gives no answer through Tor, after one retry, counts as blocked.

- Every start URL blocked at the start: the scan fails before any scanner runs, with "Blocked through Tor: the site challenged or refused Tor", or "No start URL answered through Tor" when none answered at all.
- Some blocked at the start, or any blocked at the end: the scan gets the warning, which names them.
- If `outrider-egress-tor` cannot probe the start URLs within 10 minutes at the start, the scan fails with "Outrider could not probe the site through Tor" before any scanner runs. A probe that cannot run at the end gives the warning.

When Tor stops in the middle of a scan, nothing falls back to your host's address. The scanners' requests fail. Outrider asks Tor every 15 seconds whether it is ready, and once every answer has been no for 2 minutes, the scan fails with "Tor was not ready, or reported its network down, for 2 minutes, so the scan stopped." With the asks 15 seconds apart, that is 2 to 2¼ minutes after the first answer of no, and up to 2½ minutes after Tor stopped. One answer of yes starts the 2 minutes again.

Ready means Tor has finished bootstrapping and sees its own network live. A Tor that loses its way to the Tor network stays bootstrapped, and marks its network down once a circuit it builds times out with nothing heard from the network since the circuit began. With requests keeping it building circuits, as a scan's do, that took 63 seconds when measured on a Tor whose network was taken away, and 122 seconds on one whose packets were dropped. Add up to 15 seconds to Outrider's next ask, then the 2 to 2¼ minutes of asks, and such a scan fails 3 to 4½ minutes after its Tor lost its network (63 + 0 + 120 seconds at least, 122 + 15 + 135 at most). Once the network was back, Tor marked it live again within 32 seconds, with no request needed.

On both routes, ZAP and feroxbuster count how many of their answers were walls: a 403, 429 or 503, and for feroxbuster also each answer in a run of 50 or more that are all the same page, as a wall served with a 200 gives. When walls make half or more of at least 50 answers, or of fewer than 50 when every answer was a wall and a probe found a start URL answering with a 403, 429 or 503, the scan gets the warning too.

feroxbuster also counts the requests that got no answer at all: a timeout, a refused connection, or a request egress could not carry to the site, which it ends without an answer, as a site that stopped answering, a site that went down or an egress that went down leaves. When they make half or more of at least 50 requests, the scan gets the warning, which says so, for example "feroxbuster got no answer to 97% of its 1200 requests." It counts them only in a run that finished, since a run stopped at its time limit or by a cancel writes no totals. A feroxbuster run that got no answer at all, as one whose route was down from its first request does, fails however few requests it sent, and the scan's page shows beside its run "read the tool's findings: feroxbuster got no answer from the site". A run that failed adds nothing to the fixed list.

A site that is down when a scan starts ends the scan there: a direct scan none of whose start URLs egress can reach fails before any scanner runs, as [Scope and refused destinations](#scope-and-refused-destinations) describes, and a Tor scan fails with "No start URL answered through Tor". One that goes down during the scan leaves the scanners' requests unanswered, on http:// as on https://, as above. Egress also logs each start URL's host and port it could not reach as unreachable, which cuts the scan's coverage short, and the scan then lists what the earlier scan found and this one did not under **Not found this time**, with the caveat that it may still be there, never as fixed. The API's findings view and MCP's `findings_view` carry `coverage_warning` beside `blocked_warning`.

What this cannot catch, on either route unless it says otherwise:

- A block page Outrider does not know, served with a 200, can read clean. The probes count a 200 only when it is one of the known challenge or block pages, ZAP never counts a 200 as a wall, and feroxbuster counts one only in a run of 50 or more answers that are all the same page, which its wildcard filter can drop.
- A block that starts late in the scan and answers with a bare 403, 429 or 503 shows only in the counts, once its walls reach half of the answers. A Tor scan's end probe misses it, since a bare 403, 429 or 503 is no block there.
- A direct scan probes its start URLs once, at the start, to find redirects out of its scope and whether any start URL answers. Its probe judges no block: the statuses it saw count only toward the rule for fewer than 50 answers above. So a direct scan reads as blocked from the counts alone, and a block that starts mid-scan shows only once its walls reach half of the answers.
- A firewall that blocks only scanners' user agents lets the probes through, since they send Tor Browser's, so only the counts can show it.
- A site whose own front end answers while the server behind it is down, as a CDN's 502, 521 or 522 does, reads as answering: egress reaches it and no request goes unanswered, so what the scan no longer finds can list as fixed.
- Tor that stops for less than 2 minutes in the middle of a scan fails the requests sent meanwhile, and the scan reads as its counts and its end probe say.
- Tor marks its network down only once it has timed 100 circuit builds, and only while it builds circuits. A new install's Tor took about 20 minutes to time 100 when measured, and keeps the count across restarts in `tor-data`, but starts it again after each outage it notices. Until then, a Tor that lost its way out still answers ready. A Tor scan that starts then fails at its start probe with "No start URL answered through Tor". One already running runs on, its requests failing, until its scanners end or reach their time limits, and its end probe then finds no start URL answering, so it reads as blocked, never as clean.
- A Tor that has marked its network down marks it live again only once a cell reaches it, so one that then builds no circuit may stay down, refusing Tor scans, until `outrider-tor` restarts. `docker compose restart outrider-tor` clears that state. Both measured outages came back on their own within 32 seconds, and a Tor that stays down was not seen or measured.
- A start URL that redirects through a cookie check is judged by the redirect it ends on, and reads as not blocked, since the probes keep no cookies.
- A start URL that redirects to a host or port the scan does not cover cuts the scan's coverage on either route, as [Scope and refused destinations](#scope-and-refused-destinations) describes.
- A start URL that answers with a page and then sends the browser to another host of the site, such as `www.example.com`, by a meta refresh or a script, or a landing page whose links all lead to such a host, shows that host only under **Other hosts of the site**, as a hint, with no coverage warning.

### Changed certificates

The scanners do not check certificates, so a Tor exit could answer with a certificate of its own and feed the scan false findings. Outrider checks only the certificates testssl.sh saw on its own connections: a testssl.sh run that completes records the certificate each HTTPS host and port served it. When a scan's certificate on a host and port differs from the one recorded by the latest earlier scan that recorded one there, on either route, the scan's page, the site's page and the export flag **Certificate changed**. A renewal flags it too, so check when the site's certificate was issued. A site's first scan, and a host no earlier scan recorded a certificate on, have nothing to compare with.

A missing flag proves nothing. Each scanner leaves Tor on circuits of its own, so ZAP, nuclei and feroxbuster usually go through other exits than testssl.sh, and an exit that intercepts their connections goes unseen. A testssl.sh run that does not complete records no certificate, so its scan shows no flag either. Its 2 hours through Tor were not measured, and a run that uses them up ends timed out.

### What a Tor scan cannot hide

- The site, and a CDN in front of it, sees Tor exits and can tell a scanner from a person.
- A site you scan both directly and through Tor can link the two kinds of scan by their request pattern. The new scan form says so when the site already has scans of the other route.
- In an Attack scan, katana's Chromium reports your host's CPU core count to the pages it loads.
- `outrider-tor` connects to the Tor network whenever Outrider runs, whether or not you scan through it, so your ISP, and anyone else who watches your host's traffic, can see that it uses Tor.

### Tor's guards and log

Tor keeps its state in the `tor-data` volume, which only `outrider-tor` mounts. The state holds Tor's guards, the relays it enters the Tor network through, so across restarts Tor shows your host's address to as few relays as it can. `docker compose down --volumes` deletes the volume, and Tor then picks new guards, so leave the volume in place.

If `docker logs outrider-tor` shows a warning that an application "is giving Tor only an IP address", ending in "Rejecting.", Tor refused a request that `outrider-egress-tor` sent with an address instead of a host name. The Tor egress should never do that, so report it as a bug.

### Docker version and address range

- Docker Engine must be 26.0.0 or later, or 25.0.5 or 23.0.11 or later in those release lines. The scanners and `outrider-egress-tor` sit only on internal networks. Older engines still forward a DNS lookup from such a container to the host's resolvers, so a name a scanner or its browser looked up itself would go out from your network instead of through Tor. `docker version --format '{{.Server.Version}}'` prints your engine's version.
- The address range `10.234.0.0/29` must be unused on the host. `compose.yaml` pins `tor-link`, the network between `outrider-egress-tor` and `outrider-tor`, to it, with `outrider-tor` at `10.234.0.2` and `outrider-egress-tor` at `10.234.0.3`, because the Tor egress reaches Tor by address and Tor admits only the Tor egress's address. If another Docker network already uses part of the range, `docker compose up` stops with Docker's "Pool overlaps" error, even for an install that never scans through Tor. To move it with plain Docker Compose, put a `compose.override.yaml` beside `compose.yaml`, which Compose reads with it and an update leaves alone, and change the subnet, both addresses and the three settings that name them, as this example does for `10.234.1.0/29`:

  ```yaml
  services:
    outrider-egress-tor:
      networks:
        tor-link:
          ipv4_address: 10.234.1.3
      environment:
        OUTRIDER_EGRESS_TOR_SOCKS: "10.234.1.2:9050"
    outrider-tor:
      networks:
        tor-link:
          ipv4_address: 10.234.1.2
      environment:
        OUTRIDER_TOR_SOCKS_ADDRESS: 10.234.1.2
        OUTRIDER_TOR_CLIENT_ADDRESS: 10.234.1.3
  networks:
    tor-link:
      ipam:
        config:
          - subnet: 10.234.1.0/29
  ```

  On Unraid, change the same values in the file under **Edit Stack** > **Compose File** instead, and again each time you paste a new `compose.yaml` there, since the paste replaces your change.

### Tor's version

`outrider-tor` installs Tor from the Tor Project's package repository, at the version `deploy/scanners/scanners.toml` pins. The repository keeps only its newest build, so each Tor release, and each republish of the repository's signing key, breaks every image build (`python make.py images`) until `/scanner-upgrade` moves the pin. A Tor release shows as apt's `Version '<package>' for 'tor' was not found`, and a new key as a `digest mismatch` on the key's download. This matters only when you build the images.

## Updating

Pulling brings new images, never a new `compose.yaml`, so update in this order, from the directory that holds `compose.yaml`:

1. Read the [release notes](https://github.com/0xntpower/Outrider/releases) of each release since yours. The same notes are in [CHANGELOG.md](CHANGELOG.md).
2. When a release changes `compose.yaml`, the top of its notes says so and gives the step to fetch the new file, which is usually:

   ```sh
   curl -fsSL -o compose.yaml https://github.com/0xntpower/Outrider/releases/latest/download/compose.yaml
   ```

   Your `.env` stays as it is.
3. If `.env` pins `OUTRIDER_VERSION` to a release, set the new version there.
4. Check that the data directory is owned by uid 65532, and if it is not, run `sudo chown 65532:65532 data`, with your `OUTRIDER_DATA` path in place of `data`. 0.2.0 is the first release that keeps its database there, so an install from before it may have a directory Outrider cannot write to, and then `outrider` exits at start and restarts in a loop.
5. Pull the new images and recreate the containers:

   ```sh
   docker compose pull
   docker compose up -d
   ```

On Unraid, read the notes first as well. When a release changes `compose.yaml`, paste the new file under **Edit Stack** > **Compose File**. Check the data directory's owner as in step 4, with `chown 65532:65532 /mnt/user/appdata/outrider/data` from the Unraid terminal if it needs changing. Then click **Update Stack**, which pulls the images and recreates the containers whose image changed.

## Developing

You need an x86-64 (amd64) machine with Docker, and Python 3.11 or later. `make.py` runs every build, lint and test step inside a pinned build container, which it builds on first use, so the first run takes several minutes.

```sh
git clone https://github.com/0xntpower/Outrider.git
cd Outrider
python make.py -h
python make.py check all
```

Use `python3` where `python` is not on your path. `dev` is the default branch. Branch from it, and run `python make.py check all` before your work merges back. The conventions are in [CLAUDE.md](CLAUDE.md) and the coding standards in [docs/standards](docs/standards).

## License

Apache License 2.0. See [LICENSE](LICENSE).
