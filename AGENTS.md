# Watchtower agent guidance

Read `CLAUDE.md` and `AI_HANDOFF.md`; follow the shared workflow in `C:/Users/User/AGENTS.md`.

- Production is the existing `watchtower` systemd service. `deploy.ps1` requires committed code matching `origin/main`, backs up code, preserves `.env` and the database, then restarts and checks health.
- SSH telemetry is implemented in `probes/ssh_security.py`; its scope, thresholds and recovery are in `docs/ssh-security.md`. Owner-approved private aggregate notifications and daily Scanner reliability checks are documented in `docs/monitor-reliability.md`. Keep credentials and recipient settings unchanged.
- Raw authentication messages, addresses and usernames must not enter stored results, source control, model prompts or external notifications. The state file contains only the last collection time and rule version.
- Run `python -B -m unittest discover -s tests` in an environment with `requirements.txt` installed. Synthetic tests must not invoke live attacks or real notifications.
- The public repository must contain no credentials or private infrastructure details. Ignored `evidence/` holds local deployment receipts.

- `probes/web_security.py` counts requests in the website's own access log on the server; read `docs/web-security.md` for its rules and privacy. The Windows task `WatchtowerWebSecurity` only uploads the daily Scanner result.

## Changelog

### 2026-12-29 — Website attack check follows the website to the server

- The website left Vercel on 27 December, and the check kept reading Vercel's now empty numbers as normal. It now reads the access log on the server, needs no Windows PC, and refuses to judge a silent log.
- New rules `web-traffic-v2`: `path_scan` replaces `mitigation_burst`, and `request_volume` rises from 1,000 to 3,000. The Vercel collector and its pinned CLI are removed; `docs/web-security.md` names the commit that still has them.

### 2026-12-02 — Deterministic Mac health monitoring

- Added the native Mac collector, separate Windows relay and five-minute VPS receiver. See `docs/mac-health.md` for evidence boundaries, alert behavior, triage exclusion and rollback.
- For this code rollout use `deploy.ps1 -CodeOnly` with the existing pinned VPS alias. Keep the private dependency candidate separate from production.
- Production deployment `6345037a0ee249721ac8c35ea028cbc1b27bc6cf` verified on 2 December. Mac launchd and the Windows relay run separately on a five-minute cadence. Exact source, schedule and notification receipts are in ignored `evidence/mac-health-rollout-20261202/`.
- Follow-up production deployment `d4c756d6ed85af33daabfdad7437edaf88043ecc` holds in-flight launchd counters and alerts when an active receiver loses its mapping. Targeted tests passed on Windows and VPS staging. Both releases used the existing dependency environment.

### 2026-11-28 — Dependency candidate staging verified

- Prepared a separate three-package candidate; 47 Windows and 47 isolated Linux tests passed, all 40 installed versions match and pip check succeeds. Production remains unchanged pending explicit cutover approval.
- Old VPS pip22 hash mode mishandles the PyJWT extra: install the complete exact hash-locked list with --no-deps, then require pip check and version parity. Do not use unlocked deploy.ps1 for this dependency-only change. Private candidate/rollback plan is referenced in AI_HANDOFF.md.


### 2026-11-28 — Exact dependency source inventory

- Added `requirements.lock` with exact versions, artifact hashes and source-declaration drift binding. Scope and remaining runtime boundaries: `DEPENDENCY_INVENTORY.md`. Resolution and Scanner parsing verified; no installed-package or deployment change.


### 2026-11-28 — Private monitoring rollout verified

- Deployed6293aa7 through the existing production script. 47 local/VPS tests passed; deployed file hashes, JSON health and startup/natural11:19HKT probes verified. Windows natural11:17 collector exited0.
- Final Scanner run `afecddb44c8d44dfbb6367819553b702` reached the VPS; read-only probe evaluation preserves scan_partial / CURRENT rules. Natural collector 11:37:57 exited 0; VPS natural probe 11:39:46 consumed the same run with health ok (`final-natural-receipt.json`). Receipt: `evidence/reliability-rollout-20261128/final-scanner-receipt.json`.
- Real scan_partial notification was accepted and provider-delivered to the existing owner recipient; no phone-receipt claim. Receipts: ignored evidence/reliability-rollout-20261128. Rollback monitor-code-20261128-111430.tgz preserves configuration/database/state.

### 2026-11-28 — Reliable private security notifications and daily-result monitoring

- Added per-rule security alerts, collection-error isolation, provider-accepted recovery retries and health visibility for failed delivery or probe pipelines. Corrected configured HTTP latency thresholds.
- Added daily Scanner artifact heartbeat over the existing five-minute collector, 26-hour run freshness and 15-minute relay freshness. Partial scans remain visible; missing evidence never implies success.
- Only actionable SSH bursts/correlation and web mitigation/volume bursts notify the existing private channel. These alerts stay outside AI triage. Rollout evidence follows in the handoff.


### 2026-11-28 — Pin AWS relay and triage to the existing default profile

- Both CloudWatch CLI paths now explicitly select default; filters, log scope, queries, aggregate results, uploads and notification behavior are unchanged. The next existing local relay cycle reads these scripts; no VPS deployment or task edit is required.
- Installed-source synthetic checks and live isolated relay/triage log reads passed without upload, diagnosis or email. The unrelated output-check suite could not start locally because aiosqlite is absent; no dependency changes made.
- AWS policy activation and restricted/natural-cycle acceptance remain pending the Owner transition recorded privately by SEC-02. Do not equate successful log access with healthy Short Alpha business output.


### 2026-11-28 — Website telemetry production verified

- Deployed `b431621`, then exact-window fix `feb14c2`, through the existing production script. Final deployed source hashes, localhost health and dashboard/API matched; 38 local/VPS checks and nine focused window checks passed.
- Limited interactive-user task `WatchtowerWebSecurity` runs every five minutes; natural 04:42/04:47 HKT runs exited 0 and uploaded complete scoped counts. VPS startup 04:43 and natural 04:48 HKT ticks recorded mitigation/path-probe indicators with exact window endpoints; zero web notification rows.
- Latest rollback is `~/watchtower/backups/monitor-code-20261128-044333.tgz`; earlier `monitor-code-20261128-044116.tgz` restores the pre-web runtime. Receipts retained under ignored `evidence/web-rollout-20261128/`; no firewall or website deployment change.

### 2026-11-28 — Preserve exact website observation windows

- Persist both UTC window endpoints in each dashboard/database summary so delayed rolling observations can be investigated without inferring their times from collection time.
- Initial deployment `b431621` passed health/source verification and received real mitigation/probe-path aggregates. The timestamp follow-up passed nine focused local and 38 VPS tests; final deployment receipt follows in the handoff.

### 2026-11-28 — Aggregate website request and WAF detection

- Added exact-scope Vercel action/rule collection, sensitive-path indicators, mitigation/volume thresholds and a dashboard-only five-minute probe.
- Validate scope/window/counter consistency, truncation, stale reports and gaps; do not infer quiet results from missing data. Existing SSH, relay, notification and triage behavior remains in place.
- Added pinned local CLI setup and a limited-user task installer. Verification and deployment receipt are recorded in `AI_HANDOFF.md`; no website/WAF enforcement changes.

### 2026-11-28 — Aggregate SSH authentication monitoring

- Added a five-minute probe over a bounded 15-minute SSH journal window, including failure bursts, invalid-user bursts, distributed failures and failure-then-success correlation.
- Missing access, malformed/truncated input and collection gaps remain errors. Stored summaries contain counts and signal names only.
- Registered dashboard-only operation, with synthetic regression coverage for detection, redaction, collection limits, checkpoints and notification suppression. Deployment verification is recorded in `AI_HANDOFF.md`.
- Deployed `c0d6ef1` through `deploy.ps1`; 29 tests passed both locally and in VPS staging, deployed hashes matched, and localhost health/dashboard/API verified. Existing Lightsail rules do not expose port 8080; use the existing SSH access, never open a port implicitly.
