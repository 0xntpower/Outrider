# Changelog

## 0.2.0

This release changes `compose.yaml`. Download `compose.yaml` from this release over the one beside your `.env`, then run `docker compose up -d`. If `.env` leaves `OUTRIDER_VERSION` at `latest`, run `docker compose pull` before that, because `up` keeps using a `latest` image it already has. The new file adds four containers (`outrider-egress`, `outrider-nuclei`, `outrider-testssl` and `outrider-zap`), two networks, five named volumes and the `OUTRIDER_HOSTS` setting. If you reach the dashboard by any name other than `127.0.0.1`, `localhost` or `[::1]`, such as through a reverse proxy, add that name to `OUTRIDER_HOSTS` in `.env`, or the dashboard answers 403.

Outrider now scans websites:

- Sites, each a name and up to 20 start URLs. The hosts of the start URLs are the site's scope.
- Scans started by hand, one at a time, by ZAP 2.17.1, nuclei 3.11.1 with nuclei-templates v10.5.3, and testssl.sh 3.2.5, side by side. Safe, the default, sends no attack payloads. Attack adds them, and only runs once you confirm the site's owner agreed.
- An optional session for a scan, pasted as request headers. It is sent over HTTPS only, never reaches the database, and is deleted when the scan's jobs end.
- `outrider-egress`, the scanners' only way out. It admits the running scan's hosts at public addresses and nothing else, and the scan's page lists what it refused.
- One list of findings per scan, sorted by severity, with one rule's hits on one host collapsed into one finding. A dismissal holds in every scan of the site, and each scan marks what is new and what is fixed since the last scan it can be compared with.
- An export of each scan as one self-contained HTML file, which prints to PDF.
- `OUTRIDER_HOSTS`. The dashboard answers only loopback and the names listed there, and refuses changes a browser marks as coming from another site.

## 0.1.1

Checks that a release reaches installations.

## 0.1.0

First build: the repository, its gate, CI and release pipeline, and a placeholder page.
