<p align="center">
  <img src="assets/outrider.svg" alt="Outrider icon" width="120">
</p>

# Outrider

Outrider is a Self-hosted website security scanning orchestrator. It runs several popular web security scanners as one scan, uses each for what it's best at, and gives you a single clean report to go through. It ships as a Docker Compose app for x86-64 (amd64) Docker hosts, Unraid included. There is no arm64 image yet.

## Status

Outrider is early, and it is built for one owner: there is no login, no user accounts and no scheduled scans. Before a release is published, the release pipeline runs a Safe scan of a small, deliberately vulnerable test site and checks that it completes with findings from every scanner.

## Keep it private

Outrider scans any public site it is given, attack payloads included. Anyone who can reach its dashboard can use it to scan or attack any site on the internet from your IP address. Never expose it to the internet or to people you do not trust.

`compose.yaml` publishes the dashboard on `127.0.0.1` only, through `OUTRIDER_BIND`. Leave that default alone. To use Outrider from another machine, open an SSH tunnel to the Docker host instead of changing the bind address:

```sh
ssh -L 8730:127.0.0.1:8730 user@docker-host
```

Then open http://127.0.0.1:8730 on the machine you ran it from.

The dashboard answers only requests addressed to `127.0.0.1`, `localhost` or `[::1]`, on any port, or to a name listed in `OUTRIDER_HOSTS`. Any other name gets a 403, so a web page cannot reach the dashboard through a DNS name it points at your machine. It also refuses a change that the browser marks as coming from another site. If you reach Outrider through a private reverse proxy such as Tailscale Serve, add the name your browser uses to `OUTRIDER_HOSTS`, with its port, for example `docker-host.your-tailnet.ts.net:8730`. A browser leaves ports 443 and 80 out of the name it sends, so for a proxy on those ports, list the name without a port.

## Install with Docker Compose

You need an x86-64 (amd64) host with Docker and the Compose plugin. The containers' memory limits add up to about 7 GB, 4 GB of it ZAP's and 2 GB nuclei's.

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

On the site's page, choose **Start a scan**, pick a level, add a session if the scan needs one, and start it. Outrider runs one scan at a time, and a scan started while another runs waits in a queue. ZAP, nuclei and testssl.sh run side by side, and the scan's page shows each one's progress. **Cancel scan** stops them. nuclei and testssl.sh keep what they found so far, marked partial, and ZAP keeps nothing.

ZAP and nuclei each send at most 20 requests a second, 4 at a time, so the site sees about 40 a second from the two. testssl.sh sends few. At that rate a Safe scan of the small test site takes about 13 minutes. A site with more pages or more start URLs takes longer. Each scanner has a time limit that grows with the number of start URLs, and one that runs out ends timed out.

If Outrider restarts during a scan, that scan fails with "Outrider restarted mid-scan". A queued scan stays queued, unless it has a session (see [Sessions](#sessions)).

### Safe and Attack

| Scanner | Safe | Attack |
|---------|------|--------|
| ZAP | Crawls from the start URLs with its spider and runs its passive checks on what it finds | Adds ZAP's active scan, which sends attack payloads, injection and XSS among them, to what the spider found |
| nuclei | Runs its HTTP templates, except the intrusive, dos and fuzz ones, with no out-of-band checks | Adds the intrusive templates and the out-of-band checks. The dos and fuzz templates never run, nor do the few that always reach a port or host outside the scan, which egress would refuse |
| testssl.sh | Tests the TLS setup of each HTTPS host and port | The same as Safe |

Safe is the default. It runs ZAP's spider and passive checks, the nuclei templates that nuclei-templates does not tag intrusive, dos or fuzz, and testssl.sh. Those tags are upstream's, so Safe is only as gentle as they are: a template that sends an exploit without the intrusive tag runs at Safe. Attack submits the site's forms with attack payloads, so it can send email and create records such as accounts or orders. The form asks you to confirm that the site's owner agreed to the attack scan, and the server refuses one without that confirmation.

nuclei's out-of-band checks need a server the site can call back to, so an Attack scan may also reach ProjectDiscovery's public interaction servers, under `oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun` and `oast.me`. Those servers see the callbacks the site makes.

### Sessions

To scan pages behind a login, paste headers from your logged-in browser into **Session**, one `Name: value` per line, such as a `Cookie` or an `Authorization` header. ZAP and nuclei send them with every request, and testssl.sh does not use them. A session holds up to 10 headers, no name twice, and no `#` in a value, which nuclei would cut off.

A scan with a session runs over HTTPS only. Every start URL of the site must be `https`, and the scan never connects on port 80, so the session never crosses the network in clear text. The database records only that the scan had a session. Outrider holds the headers in memory until it hands the scanners their jobs, and each scanner deletes its copy when its job ends. A queued scan with a session fails if Outrider restarts before the scan starts, because the session is gone. Start it again.

### Scope and refused destinations

The scanners sit on a Docker network with no route out. Their only way out is `outrider-egress`, a proxy that admits a connection only to the running scan's hosts and ports, or in an Attack scan to nuclei's out-of-band servers, and only when every address the host resolves to is public. It always refuses private, loopback, link-local and shared (CGNAT, which Tailscale uses) addresses, so neither a DNS record nor a redirect can send a scan into your network.

When a site redirects to a host you did not name, or a scanner follows a link to one, egress refuses those requests. When that host is on the site's own domain, such as `www.example.com` while you scan `example.com`, the scan's page warns that coverage was cut short and lists the refused destinations, grouped by host, and the export lists them too. To scan such a host, add a start URL on it to the site and scan again. A start URL's host and port that egress cannot connect to is listed the same way, as unreachable, so a site that is down never reads as clean. Hosts on other domains, such as the fonts, analytics and CDN files a page loads, are listed apart under **Not fetched from other sites**. Outrider does not count them as cutting coverage, so they never set the warning. If a start URL redirects to one of these sites, that site's pages were not scanned.

### Findings, dismissals, new and fixed

A scan's findings are one list sorted by severity: critical, high, medium, low and info. A rule that fires on many URLs of one host is one finding with all of its locations, up to 100 listed and the full count shown. Each scanner reports its own findings, so two scanners that find the same issue give two findings. A site's page shows the findings of its latest completed scan, with its level, and says first which of its scanners did not complete and whether its coverage was cut short.

Open a finding to see its details, and choose **Dismiss** to mark it a false positive, with a reason if you want one. A dismissal holds in every scan of the site, later ones included. Dismissed findings move under the **Dismissed** filter, and **Restore** brings one back.

A scan is compared with the site's latest earlier completed scan that matches it on level, on whether it had a session, and on hosts. The **New** filter lists the findings that earlier scan did not have, and **Fixed since the earlier scan** lists the ones it had that are gone. When a scanner did not complete in one of the two scans, its findings are marked **Unknown** instead of new, and it adds nothing to the fixed list. With no such earlier scan, the page says there is nothing to compare with yet.

### Export

**Export report** on a scan's page downloads the scan as one HTML file. It states which scanners ran, at which level, and which did not complete, ahead of the findings. It leaves out the dismissed findings and says how many there were, and it says whether the scan had a session without holding it. The file loads nothing and runs no script, so it reads the same opened from disk. To make a PDF, print it from the browser.

### Use Outrider from an agent (MCP)

Outrider serves an MCP server at `/mcp` on the dashboard's port. It sits behind the same Host and cross-site rules as the dashboard, so an MCP client reaches it where a browser reaches the dashboard. Add it to Claude Code through the SSH tunnel from [Keep it private](#keep-it-private):

```sh
claude mcp add --transport http outrider http://127.0.0.1:8730/mcp
```

Or through a private proxy whose name is in `OUTRIDER_HOSTS`:

```sh
claude mcp add --transport http outrider https://<host>:8730/mcp
```

The tools do what the dashboard does: `status_view` gives the version and whether Tor is ready, `sites_view` and `site_change` read and change sites, `scans_view`, `scan_start` and `scan_act` read, start, cancel and delete scans, `findings_view` and `finding_act` read findings and dismiss or restore them, and `scan_export` gives a scan's HTML report.

Sessions stay in the dashboard. No tool takes or returns one, so an agent starts only scans without a session.

An Attack start asks you first. `scan_start` at the Attack level starts nothing and answers with a question and a confirmation. Outrider's instructions tell the agent to ask you that question in its own question dialog and to send the confirmation back only on your yes. A confirmation starts one scan.

The confirmation holds only for an agent that follows those instructions. The answer that asks the question also carries the confirmation, so an agent that ignores them can send it back without asking you. So can an agent steered by text from a scanned site, which reaches it through `findings_view`. The confirmation also binds only agents that use MCP. Any program that can reach the dashboard can start an Attack scan through the JSON API, as the dashboard does, so an agent with a shell on a machine that reaches Outrider is not held by it. Closing that needs a login, which Outrider does not have.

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
