# Changelog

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
