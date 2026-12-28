# Website attack indicators

`winwin-web-security` reads the website's own access log every five minutes and counts the last 30 minutes. It only observes. Nothing is blocked, and no website or firewall setting is changed from here.

## Where the numbers come from

Caddy serves the website on the same server as Watchtower and writes one JSON line per request to the file named in `config.py`. Its settings live in the website's repository, `deploy/winwin.caddy`. Each line has the time, method, path, status, size and duration. The visitor's address, browser, headers and the part of the URL after `?` are never written. `probes/web_security.py` keeps paths in memory only while it counts; the database, dashboard and emails get totals and signal names.

Caddy starts a new file by size, so the probe reads every file that was written to within the window.

## Rules `web-traffic-v2`

| Signal | Meaning | Email |
|--------|---------|-------|
| `path_scan` | 50 different paths were refused or do not exist (status 400 to 498), as when a scanner works through a list | yes |
| `request_volume` | 3,000 requests | yes |
| `sensitive_path_probe` | someone asked for one of five fixed paths such as `/.env` | dashboard only |
| `collection_error` | the log cannot be read, or its last request is over 15 minutes old | yes |

- `path_scan` counts paths, not requests. Browsers ask again and again for the same few icons a site lacks, and that must not look like a scan.
- `request_volume` was 1,000 until 29 December 2026. Ordinary trading days passed that, so it sent several emails a day.
- Watchtower itself opens the site every five minutes. A silent log therefore means that the log or the website stopped, never that all is quiet.

These are reasons to look, not proof of a break-in. Slow scans, plain HTTP requests that are only redirected, requests that name another host and what a request body contains are not covered. Windows overlap, so do not add them up. Alerts stay outside AI triage; their lifecycle is in `monitor-reliability.md`.

## Changing it

Run the tests as in `AGENTS.md`, then the whole suite in a separate folder on the server, then `deploy.ps1 -CodeOnly`. Afterwards check `/health`, one natural five-minute result, and that its count matches a separate reading of the log. To go back, restore the code backup that `deploy.ps1` names.

## Before 29 December 2026

The website ran on Vercel. A collector on the Windows PC read Vercel's firewall totals and uploaded them, and the rules counted blocked requests. When the website moved, that source went quiet and the check kept calling it normal. If the website goes back to Vercel, take `probes/web_security.py`, `relay/web_security.py`, `relay/setup-web-tools.ps1`, `relay/vercel-cli/` and this page from commit `272d3ca`.

The Windows task `WatchtowerWebSecurity` and its upload keep their names, but now carry only the daily Scanner result for the `devops-scanner` probe. `data/web-security-config.json` and `data/web-security-state.json` are no longer read.
