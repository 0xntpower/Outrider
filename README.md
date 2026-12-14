<p align="center">
  <img src="assets/outrider.svg" alt="Outrider icon" width="120">
</p>

# Outrider

Outrider is a self-hosted website security scanning orchestrator. It runs several popular web security scanners as one scan, uses each for what it's best at, and gives you a single clean report to go through. The scanners are ZAP, nuclei, testssl.sh and feroxbuster, with katana crawling the site for nuclei in an Attack scan. A scan leaves from your host's address or through Tor, and an agent can use Outrider through its MCP server.

Outrider ships as a Docker Compose app for x86-64 (amd64) hosts, Unraid included. There is no arm64 image yet.

## Status

Outrider is early and built for one owner: there is no login, for the dashboard or for agents, no user accounts and no scheduled scans. Before a release is published, the pipeline runs two Safe scans of a small, deliberately vulnerable test site, one direct and one through a stand-in for Tor, and checks that each completes with a finding from each scanner.

## Keep it private

Outrider scans any public site it is given, attack payloads included. Anyone who can reach its dashboard can use it to scan or attack any site from your IP address. Never expose it to the internet or to people you do not trust.

`compose.yaml` publishes the dashboard on `127.0.0.1` only, through `OUTRIDER_BIND`. Leave that default alone. To use Outrider from another machine, open an SSH tunnel to the Docker host and browse to http://127.0.0.1:8730:

```sh
ssh -L 8730:127.0.0.1:8730 user@docker-host
```

The dashboard answers only requests addressed to `127.0.0.1`, `localhost`, `[::1]` or a name listed in `OUTRIDER_HOSTS`, and refuses a change the browser marks as coming from another site. Behind a private reverse proxy such as Tailscale Serve, add the name your browser uses to `OUTRIDER_HOSTS` with its port, for example `docker-host.your-tailnet.ts.net:8730`, or without one when the proxy is on 443 or 80.

## Install

You need:

- an x86-64 host with Docker and the Compose plugin
- the address range `10.234.0.0/29` unused on the host (see [Address range](#address-range))
- for scans through Tor, Docker Engine 26.0.0 or later, or 25.0.5 or 23.0.11 or later in those release lines. Older engines forward a scanner's DNS lookups to the host's resolvers, outside Tor.
- about 7.5 GB of memory for the containers' limits, 4 GB of it ZAP's and 2 GB nuclei's

Outrider runs as uid 65532, so its data directory needs that owner:

```sh
mkdir outrider && cd outrider
curl -fsSL -o compose.yaml https://github.com/0xntpower/Outrider/releases/latest/download/compose.yaml
mkdir -p data && sudo chown 65532:65532 data
docker compose up -d
```

Open http://127.0.0.1:8730. `curl http://127.0.0.1:8730/healthz` returns the running version.

Every setting has a default. To change one, download the template as `.env` beside `compose.yaml` and edit it:

```sh
curl -fsSL -o .env https://github.com/0xntpower/Outrider/releases/latest/download/env.example
```

| Variable | Default | What it sets |
|----------|---------|--------------|
| `OUTRIDER_VERSION` | `latest` | The image tag: a release version, or `latest` |
| `OUTRIDER_BIND` | `127.0.0.1` | The host address the dashboard is published on |
| `OUTRIDER_PORT` | `8730` | The host port the dashboard is published on |
| `OUTRIDER_HOSTS` | empty | Other names the dashboard answers to, comma-separated, each `host` or `host:port` |
| `OUTRIDER_DATA` | `./data` | The host directory that holds the database, owned by uid 65532 |

### Unraid

Outrider runs on Unraid through the Compose Manager plugin.

1. Install **Compose Manager** from the Apps tab.
2. In the Unraid terminal, run `mkdir -p /mnt/user/appdata/outrider/data && chown 65532:65532 /mnt/user/appdata/outrider/data`.
3. On the Docker tab, click **Add New Stack** and name it `outrider`. Under the stack's gear icon, choose **Edit Stack** > **Compose File**, paste `compose.yaml` from the [latest release](https://github.com/0xntpower/Outrider/releases/latest) and save.
4. Under **Edit Stack** > **ENV File**, enter `OUTRIDER_DATA=/mnt/user/appdata/outrider/data` and save. Without it, `./data` lands on the flash drive.
5. Click **Compose Up**, and turn on **Auto Start** if Outrider should start with the array.

Reach the dashboard through the SSH tunnel above, for example `ssh -L 8730:127.0.0.1:8730 root@tower`, with SSH turned on under Settings > Management Access.

### Address range

`compose.yaml` pins `tor-link`, the network between `outrider-egress-tor` and `outrider-tor`, to `10.234.0.0/29`. If another Docker network uses part of that range, `docker compose up` stops with "Pool overlaps", even on an install that never scans through Tor. Move it with a `compose.override.yaml` beside `compose.yaml`, which Compose reads with it and an update leaves alone. This one moves it to `10.234.1.0/29`:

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

On Unraid, change the same values in the stack's compose file, and again after each paste of a new `compose.yaml`.

## Using Outrider

### Sites and scope

A site is a name and up to 20 `http://` or `https://` start URLs. Their hosts are the site's scope: a scan reaches those exact hosts on ports 80 and 443 and any port a start URL names, and in an Attack scan nuclei's out-of-band servers. It reaches nothing else, and a subdomain is a host of its own.

The scanners sit on a Docker network whose only way out is an egress proxy. It admits only the running scan's hosts and ports, and only at public addresses, so neither a DNS record nor a redirect can send a scan into your network. When egress refuses or cannot reach a host and port a start URL names, or a start URL redirects to a host the scan does not cover, such as `www.example.com` while you scan `example.com`, the scan's page warns that its coverage was cut short and lists those destinations. Add a start URL on such a host to scan it. Other hosts of the site's own domain and hosts on other sites are listed apart and do not cut coverage. A direct scan whose start URLs all fail to answer through egress fails before any scanner runs, and its error says what egress found.

### Scans

On the site's page, choose **Start a scan** and pick a level, a route, and a session if the scan needs one. Outrider runs one scan at a time and queues the rest. The scanners run side by side, and **Cancel scan** stops them. Every scanner but ZAP keeps what it found so far, marked partial. A scan running when Outrider restarts fails.

| Scanner | Safe, the default | Attack adds |
|---------|-------------------|-------------|
| ZAP | Its spider and passive checks | Its Client Spider, which crawls in Firefox and submits the forms it finds, then its active scan, which sends attack payloads, injection and XSS among them |
| nuclei | Its HTTP templates, except those tagged intrusive, dos or fuzz | katana's crawl in Chromium, which fills in and submits forms in a scan without a session, nuclei's key templates and DAST fuzzing over what katana found, then the intrusive templates and the out-of-band checks |
| testssl.sh | The TLS setup of each HTTPS host and port | Nothing |
| feroxbuster | SecLists' `common.txt` (4,751 words) in each start URL's directory | `raft-small-words.txt` (43,897 words), also in each directory it finds |

Safe runs no browser and posts no form. It trusts upstream's tags, so a template that sends an exploit without the intrusive tag runs at Safe. Attack submits the site's forms with attack payloads, so it can send email and create records such as accounts or orders. The form asks you to confirm that the site's owner agreed, and the server refuses an Attack scan without that. nuclei's template run never uses its dos or fuzz templates, and its headless templates never run. Its out-of-band checks may reach ProjectDiscovery's public interaction servers (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me`), which see the site's callbacks.

In a direct scan, ZAP, nuclei and feroxbuster each send at most 20 requests a second, 4 at a time, about 60 a second together. nuclei and feroxbuster can burst to twice that, and katana's browser loads each page's resources at once. A Safe scan of the small test site takes about 13 minutes. Each scanner has a time limit, and one that runs out ends timed out with partial findings:

| Scanner | Safe | Attack |
|---------|------|--------|
| ZAP | 30 minutes per start URL | 2 hours per start URL |
| nuclei | 45 minutes per start URL | 90 minutes per start URL |
| testssl.sh | 10 minutes per start URL | 10 minutes per start URL |
| feroxbuster | 20 minutes per start URL | 4 hours in all |

### Sessions

To scan behind a login, paste headers from your logged-in browser into **Session**, one `Name: value` per line, such as a `Cookie` or an `Authorization` header, up to 10. ZAP, nuclei and feroxbuster send them with every request, and katana during its crawl. testssl.sh does not use them.

A scan with a session runs over HTTPS only, so every start URL must be `https`. The database records only that the scan had a session. Outrider holds the headers in memory until it hands the scanners their jobs, and each scanner deletes its copy when its job ends, so a queued scan with a session fails if Outrider restarts.

A scan with a session keeps off logout paths, those with logout, logoff, signout or signoff or a variant in a path segment or query value. A session can still end: katana can submit a logout button's form or follow a redirect into a logout path, a browser crawl can click a control that logs out through a script, and any scanner can request a logout path without those words. katana fills in no form in a scan with a session, and feroxbuster still requests paths such as `delete` and `unsubscribe` with it. Outrider does not notice when a session expires, and the rest of the scan then runs logged out.

### Findings and export

A scan's findings are one list sorted by severity. A rule that fires on many URLs of one host is one finding with all its locations. Each scanner reports its own findings, so two scanners that find one issue give two findings. **Dismiss** marks a finding a false positive in every scan of the site, and **Restore** brings it back.

A scan is compared with the site's latest earlier completed scan that matches it on level, route, session and hosts and was not blocked. **New** lists what that scan did not have, and **Fixed since the earlier scan** what it had that is gone. Fixed means the scanners did not find it this time, and a crawl's reach varies between scans. On a blocked scan, or one whose coverage was cut short, the list reads **Not found this time**.

**Export report** downloads the scan as one HTML file that loads nothing and runs no script. It names the scanners, level and route, which scanners did not complete, and the scan's warnings, then lists the findings. It counts the dismissed findings without listing them, and holds no session and no Tor exit. Print it from a browser to make a PDF.

### Agents (MCP)

Outrider serves an MCP server at `/mcp` on the dashboard's port, behind the same Host and cross-site rules. Add it to Claude Code through the SSH tunnel:

```sh
claude mcp add --transport http --scope user outrider http://127.0.0.1:8730/mcp
```

The dashboard's **Connect an agent** page gives this command for the address you opened it at. The tools do what the dashboard does with sites, scans, findings and the export. No tool takes or returns a session.

`scan_start` at Attack starts nothing at first. It answers with a question and a confirmation, and Outrider's instructions tell the agent to ask you and send the confirmation back only on your yes. That holds only for an agent that follows them: one that ignores them, or one steered by text from a scanned site, can send it without asking. Any program that reaches the dashboard can also start an Attack scan through the JSON API. Closing that needs a login, which Outrider does not have.

## Scanning through Tor

Choose **Through Tor** under **Route**, at either level. The requests leave from Tor exits through `outrider-egress-tor`, which resolves no names, so the site never sees your address and your network never looks up its name. Each scan and each scanner in it gets Tor circuits of its own, and Outrider asks Tor for new circuits when a scan ends. Tor takes a few minutes to connect after Outrider starts, and Outrider refuses Tor scans until it has.

- A Tor scan takes no session, since a Tor exit could read it, and no start URL on an IP address.
- Each scanner sends 5 requests a second, a quarter of the direct rate, so a scan takes hours. Each scanner's limit is 6 hours, 2 for testssl.sh, and feroxbuster uses only `common.txt`.
- Nothing falls back to your address. When Tor is not ready for 2 minutes in a row, the scan fails.
- The scan's page lists the Tor exits Outrider saw its circuits use. The export leaves them out.

Many sites block or challenge Tor. Outrider probes each start URL through Tor as a scan starts and ends, and on both routes counts the walls ZAP and feroxbuster hit: 403, 429 and 503 answers, and runs of identical pages. A scan it finds blocked carries a warning with the reason and is never shown as clean. The check has gaps: a block page Outrider does not know, served with a 200, can read clean.

The scanners do not check certificates, so testssl.sh records the certificate each HTTPS host and port served it, and a scan flags **Certificate changed** when it differs from the last one recorded. A renewal flags it too. The other scanners use other circuits than testssl.sh, so a missing flag proves nothing.

What a Tor scan cannot hide:

- The site, and a CDN in front of it, sees Tor exits and can tell a scanner from a person.
- A site you scan both directly and through Tor can link the two by their request patterns.
- In an Attack scan, katana's Chromium reports your host's CPU core count.
- `outrider-tor` connects to Tor whenever Outrider runs, so your ISP can see that your host uses Tor.

Tor keeps its guards in the `tor-data` volume, so leave the volume in place. `docker compose down --volumes` deletes it.

## Updating

Pulling brings new images, never a new `compose.yaml`. From the directory that holds `compose.yaml`:

1. Read the [release notes](https://github.com/0xntpower/Outrider/releases) of each release since yours, also in [CHANGELOG.md](CHANGELOG.md). A release that changes `compose.yaml` says so at the top and gives the step to fetch the new file.
2. If `.env` pins `OUTRIDER_VERSION`, set the new version there.
3. Run `docker compose pull`, then `docker compose up -d`.

On Unraid, paste a changed `compose.yaml` under **Edit Stack** > **Compose File**, then click **Update Stack**. If `outrider` restarts in a loop after an update, check that the data directory is owned by uid 65532.

## Developing

You need an x86-64 machine with Docker, and Python 3.11 or later. `make.py` runs every build, lint and test step inside a pinned build container, which it builds on first use, so the first run takes several minutes.

```sh
git clone https://github.com/0xntpower/Outrider.git
cd Outrider
python make.py -h
python make.py check all
```

`dev` is the default branch. Branch from it, and run `python make.py check all` before your work merges back. `outrider-tor` installs the Tor version `deploy/scanners/scanners.toml` pins from the Tor Project's repository, which keeps only its newest build, so a Tor release breaks `python make.py images` until the pin moves.

## License

Apache License 2.0. See [LICENSE](LICENSE).
